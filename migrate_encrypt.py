#!/usr/bin/env python3
"""One-time migration: encrypt every user's stored content under a per-user
data key (KMS-wrapped). Idempotent — rows already carrying the enc1: prefix
are skipped. Run once from a box with AWS credentials after deploying the
encrypted backend.

- users:  mint + wrap a DEK (attribute_not_exists guard)
- chats:  encrypt title
- messages: encrypt content, image, steps (owner = the chat's user)
- tasks:  encrypt prompt/result/thinking/messages under the requester's key;
          legacy rows with no user_id get their content blanked (all pre-launch
          test data)
"""
import base64
import json
import sys
import time

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REGION = "us-east-2"
CMK = "alias/ourcompute-data"
PREFIX = "freeai-"
ENC = "enc1:"
ddb = boto3.client("dynamodb", region_name=REGION)
kms = boto3.client("kms", region_name=REGION)
_ser, _des = TypeSerializer(), TypeDeserializer()


def ser(v):
    return _ser.serialize(v)


def des(v):
    return _des.deserialize(v)


def scan(table):
    out, key = [], None
    while True:
        kw = {"TableName": PREFIX + table}
        if key:
            kw["ExclusiveStartKey"] = key
        r = ddb.scan(**kw)
        out += [ {k: des(v) for k, v in i.items()} for i in r.get("Items", []) ]
        key = r.get("LastEvaluatedKey")
        if not key:
            return out


def enc(uid, dek, text):
    if text is None or text == "" or (isinstance(text, str) and text.startswith(ENC)):
        return text
    nonce = __import__("secrets").token_bytes(12)
    ct = AESGCM(dek).encrypt(nonce, str(text).encode(), str(int(uid)).encode())
    return ENC + base64.b64encode(nonce).decode() + ":" + base64.b64encode(ct).decode()


_deks = {}

def get_dek(user):
    uid = int(user["id"])
    if uid in _deks:
        return _deks[uid]
    blob = user.get("dek")
    if not blob:
        r = kms.generate_data_key(KeyId=CMK, KeySpec="AES_256")
        wrapped = base64.b64encode(r["CiphertextBlob"]).decode()
        try:
            ddb.update_item(TableName=PREFIX + "users",
                            Key={"id": ser(uid)},
                            UpdateExpression="SET dek=:d",
                            ExpressionAttributeValues={":d": ser(wrapped)},
                            ConditionExpression="attribute_not_exists(dek)")
            plain = r["Plaintext"]
        except ddb.exceptions.ConditionalCheckFailedException:
            fresh = ddb.get_item(TableName=PREFIX + "users", Key={"id": ser(uid)})["Item"]
            plain = kms.decrypt(CiphertextBlob=base64.b64decode(des(fresh["dek"])))["Plaintext"]
        _deks[uid] = plain
        return plain
    _deks[uid] = kms.decrypt(CiphertextBlob=base64.b64decode(blob))["Plaintext"]
    return _deks[uid]


def set_fields(table, key, fields):
    names = {"#%s" % k: k for k in fields}
    expr = ", ".join("#%s=:v_%s" % (k, k) for k in fields)
    vals = {":v_%s" % k: ser(v) for k, v in fields.items()}
    ddb.update_item(TableName=PREFIX + table,
                    Key={k: ser(v) for k, v in key.items()},
                    UpdateExpression="SET " + expr,
                    ExpressionAttributeNames=names,
                    ExpressionAttributeValues=vals)


def main():
    dry = "--apply" not in sys.argv
    print("MIGRATION", "APPLY" if not dry else "DRY RUN")
    users = {int(u["id"]): u for u in scan("users")}
    print("users:", len(users))
    for uid, u in sorted(users.items()):
        get_dek(u)
    print("deks ready:", len(_deks))

    chats = scan("chats")
    chat_owner = {int(c["id"]): int(c["user_id"]) for c in chats}
    n = 0
    for c in chats:
        t = c.get("title") or ""
        if isinstance(t, str) and not t.startswith(ENC):
            uid = int(c["user_id"])
            if uid not in users:
                if not dry:
                    set_fields("chats", {"user_id": uid, "id": int(c["id"])},
                               {"title": "[orphaned]"})
                n += 1
                continue
            if dry:
                n += 1
                continue
            set_fields("chats", {"user_id": uid, "id": int(c["id"])},
                       {"title": enc(uid, get_dek(users[uid]), t)})
            n += 1
    print("chat titles encrypted:", n)

    msgs = scan("messages")
    n = 0
    for m in msgs:
        cid = int(m["chat_id"])
        uid = chat_owner.get(cid)
        fields = {}
        for f in ("content", "image", "steps"):
            v = m.get(f)
            if v and isinstance(v, str) and not v.startswith(ENC):
                if uid is None or uid not in users:
                    fields[f] = "[orphaned]"  # chat or its owner already deleted
                else:
                    fields[f] = enc(uid, get_dek(users[uid]), v)
        if fields:
            if dry:
                n += 1
                continue
            set_fields("messages", {"chat_id": cid, "seq": int(m["seq"])}, fields)
            n += 1
    print("messages encrypted:", n, "of", len(msgs))

    tasks = scan("tasks")
    n = 0
    for t in tasks:
        uid = t.get("user_id")
        fields = {}
        for f in ("prompt", "result", "thinking", "messages"):
            v = t.get(f)
            if v and isinstance(v, str) and not v.startswith(ENC):
                if uid is not None and int(uid) in users:
                    fields[f] = enc(int(uid), get_dek(users[int(uid)]), v)
                else:
                    fields[f] = ""  # legacy unattributable test data
        if fields:
            if dry:
                n += 1
                continue
            set_fields("tasks", {"id": int(t["id"])}, fields)
            n += 1
    print("tasks encrypted:", n, "of", len(tasks))
    if dry:
        print("dry run — rerun with --apply")


if __name__ == "__main__":
    main()
