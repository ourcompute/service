// ourcompute-router — the always-on libp2p edge of OURCOMPUTE.
//
// Nodes dial IN (WebSocket/TCP — NAT-friendly) and keep one long-lived stream
// each. The backend POSTs tasks here; they go down the node's open stream and
// events (thinking / token / tool_call / result) come back up it as they
// happen. That's what makes the API feel like a real provider: first token in
// a second or two, thinking streamable, tool calls native. The DDB mailbox
// stays as the ledger and the fallback for nodes that aren't connected here.
//
// Identity: the router holds a persisted Ed25519 keypair; every node's "URL"
// is its peer ID (public-key hash). The HTTP API is guarded by a shared secret
// (ROUTER_SECRET) — the backend checks user API keys; the router checks the
// backend.
//
// HTTP API (guarded by X-Router-Secret):
//
//	GET  /nodes                        connected nodes (roster for the backend):
//	     node_id, handle, devices[{name,model}], busy, peer_id, connected
//	POST /route {node, model, ...}     push a task down a node's stream.
//	     stream:true  → NDJSON event stream (ack, thinking, token, tool_call, result)
//	     stream:false → single JSON result (ack still required before the result)
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const proto = protocol.ID("/ourcompute/relay/1.0.0")

// regDevice: one device as the client reports it — name is the GPU name
// straight off nvidia-smi/rocm-smi/sysctl ("NVIDIA GeForce RTX 4070"), model
// is the family that serve answers for. The backend schedules on both.
type regDevice struct {
	Name  string `json:"name"`
	Model string `json:"model"`
}

type regMsg struct {
	NodeID  string      `json:"node_id"`
	Handle  string      `json:"handle"`
	Token   string      `json:"token"`
	Devices []regDevice `json:"devices"`
}

// taskMsg is one line written down the node's stream.
type taskMsg struct {
	Task     string                   `json:"task"`
	Model    string                   `json:"model"`
	Messages []map[string]interface{} `json:"messages,omitempty"`
	Tools    []interface{}            `json:"tools,omitempty"`
	Prompt   string                   `json:"prompt,omitempty"` // legacy batch fallback
	Stream   bool                     `json:"stream,omitempty"`
}

// eventMsg is one line coming back up. Nodes emit: ack → thinking/token/tool_call* → result.
type eventMsg struct {
	Ack      bool             `json:"ack,omitempty"`
	Type     string           `json:"type,omitempty"` // thinking | token | tool_call | result
	Delta    string           `json:"delta,omitempty"`
	Name     string           `json:"name,omitempty"` // tool_call
	Args     *json.RawMessage `json:"args,omitempty"`
	Text     string           `json:"text,omitempty"`     // result
	Thinking string           `json:"thinking,omitempty"` // batch results carry it whole
	Tokens   int              `json:"tokens,omitempty"`
	TokS     float64          `json:"tok_s,omitempty"`
	Finish   string           `json:"finish_reason,omitempty"`
	Error    string           `json:"error,omitempty"`

	RecvMs int64 `json:"-"` // router-local: when this event landed
}

type node struct {
	peerID    peer.ID
	nodeID    string
	handle    string
	token     string
	devices   []regDevice
	stream    network.Stream
	events    chan eventMsg // drained by the route handler; sized for bursts
	connected time.Time
	busy      atomic.Bool  // a task is down this stream right now (set by handleRoute)
	mu        sync.Mutex   // one task in flight per node
}

type router struct {
	h      host.Host
	secret string
	nodes  map[string]*node // by node_id and by peer ID
	mu     sync.RWMutex
}

func loadOrCreateKey(path string) (ic.PrivKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err == nil {
			return ic.UnmarshalPrivateKey(raw)
		}
	}
	priv, _, err := ic.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := ic.MarshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(raw)), 0o600)
	return priv, nil
}

func (rt *router) register(n *node) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.nodes[n.nodeID] = n
	rt.nodes[n.peerID.String()] = n
}

func (rt *router) find(id string) *node {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.nodes[id]
}

// streamHandler owns one node's connection for its lifetime: registration
// first, then events forever. If a node reconnects, the new session takes the
// map slot; the old reader's cleanup guard (map still points at me) keeps from
// evicting the new one.
func (rt *router) streamHandler(s network.Stream) {
	dec := json.NewDecoder(s)
	var reg regMsg
	if err := dec.Decode(&reg); err != nil || reg.NodeID == "" {
		s.Reset()
		return
	}
	n := &node{peerID: s.Conn().RemotePeer(), nodeID: reg.NodeID, handle: reg.Handle,
		token: reg.Token, stream: s, events: make(chan eventMsg, 64), connected: time.Now()}
	for _, d := range reg.Devices {
		n.devices = append(n.devices, d)
	}
	rt.mu.Lock()
	rt.nodes[n.nodeID] = n
	rt.nodes[n.peerID.String()] = n
	rt.mu.Unlock()
	fmt.Printf("[router] node %s (handle %s, devices %v) connected as %s\n",
		reg.NodeID, reg.Handle, n.devices, n.peerID)

	for {
		var ev eventMsg
		if err := dec.Decode(&ev); err != nil {
			break
		}
		ev.RecvMs = time.Now().UnixMilli()
		select {
		case n.events <- ev:
		default:
			fmt.Printf("[router] node %s event channel full, dropped %s\n", reg.NodeID, ev.Type)
		}
	}
	rt.mu.Lock()
	if rt.nodes[n.nodeID] == n {
		delete(rt.nodes, n.nodeID)
		delete(rt.nodes, n.peerID.String())
	}
	rt.mu.Unlock()
	fmt.Printf("[router] node %s disconnected\n", reg.NodeID)
	s.Close()
}

func (rt *router) auth(w http.ResponseWriter, r *http.Request) bool {
	got := r.Header.Get("X-Router-Secret")
	if subtle.ConstantTimeCompare([]byte(got), []byte(rt.secret)) != 1 {
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return false
	}
	return true
}

func (rt *router) handleNodes(w http.ResponseWriter, r *http.Request) {
	if !rt.auth(w, r) {
		return
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	var out []map[string]interface{}
	seen := map[string]bool{}
	for _, n := range rt.nodes {
		if n.nodeID == "" || seen[n.peerID.String()] {
			continue // the map holds each node twice (by node_id and by peer ID)
		}
		seen[n.peerID.String()] = true
		out = append(out, map[string]interface{}{
			"node_id": n.nodeID, "handle": n.handle, "devices": n.devices,
			"busy": n.busy.Load(),
			"peer_id": n.peerID.String(), "connected": n.connected.Format(time.RFC3339),
		})
	}
	json.NewEncoder(w).Encode(out)
}

func (rt *router) handleRoute(w http.ResponseWriter, r *http.Request) {
	if !rt.auth(w, r) {
		return
	}
	var body struct {
		Node     string                   `json:"node"`
		Model    string                   `json:"model"`
		Messages []map[string]interface{} `json:"messages"`
		Tools    []interface{}            `json:"tools"`
		Prompt   string                   `json:"prompt"`
		Stream   bool                     `json:"stream"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Node == "" {
		http.Error(w, `{"error":"need {node, ...}"}`, 400)
		return
	}
	n := rt.find(body.Node)
	if n == nil {
		http.Error(w, `{"error":"no such node"}`, 404)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	t0 := time.Now()
	task := taskMsg{Task: "chat", Model: body.Model, Messages: body.Messages,
		Tools: body.Tools, Prompt: body.Prompt, Stream: body.Stream}
	if err := json.NewEncoder(n.stream).Encode(task); err != nil {
		http.Error(w, `{"error":"write failed (node gone?)"}`, 502)
		return
	}
	// busy while this task rides the stream — /nodes reports it so the
	// backend can schedule idle nodes first
	n.busy.Store(true)
	defer n.busy.Store(false)
	// ack first — proves the node took the task instantly
	var ack eventMsg
	select {
	case ack = <-n.events:
	case <-time.After(10 * time.Second):
		http.Error(w, `{"error":"no ack (node stalled?)"}`, 504)
		return
	}
	if !ack.Ack {
		http.Error(w, `{"error":"unexpected first event"}`, 502)
		return
	}

	if !body.Stream {
		// batch: wait for the result line, return it whole
		var res eventMsg
		for {
			select {
			case res = <-n.events:
				if res.Type == "result" {
					json.NewEncoder(w).Encode(map[string]interface{}{
						"text": res.Text, "thinking": res.Thinking,
						"tokens": res.Tokens, "tok_s": res.TokS,
						"finish_reason": res.Finish, "error": res.Error,
						"delivery_ms": ack.RecvMs - t0.UnixMilli(),
						"total_ms":    time.Since(t0).Milliseconds(),
					})
					return
				}
			case <-time.After(600 * time.Second):
				http.Error(w, `{"error":"timeout"}`, 504)
				return
			}
		}
	}

	// stream: NDJSON passthrough, flush each event as it lands
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Transfer-Encoding", "chunked")
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, `{"error":"no flusher"}`, 500)
		return
	}
	line := func(ev eventMsg) {
		json.NewEncoder(w).Encode(ev)
		fl.Flush()
	}
	deadline := time.Now().Add(600 * time.Second)
	idle := 60 * time.Second
	for {
		select {
		case ev := <-n.events:
			line(ev)
			if ev.Type == "result" {
				return
			}
			idle = 60 * time.Second
		case <-time.After(idle):
			line(eventMsg{Type: "result", Error: "idle timeout"})
			return
		case <-r.Context().Done():
			return // backend hung up — node keeps streaming into a dead channel, harmless
		}
		if time.Now().After(deadline) {
			line(eventMsg{Type: "result", Error: "timeout"})
			return
		}
	}
}

func main() {
	secret := os.Getenv("ROUTER_SECRET")
	if secret == "" {
		log.Fatal("ROUTER_SECRET env var required")
	}
	priv, err := loadOrCreateKey("router.key")
	if err != nil {
		log.Fatal(err)
	}
	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/4001", "/ip4/0.0.0.0/tcp/4002/ws"),
	)
	if err != nil {
		log.Fatal(err)
	}
	rt := &router{h: h, secret: secret, nodes: map[string]*node{}}
	h.SetStreamHandler(proto, rt.streamHandler)

	fmt.Printf("[router] peer ID: %s\n", h.ID())
	for _, a := range h.Addrs() {
		fmt.Printf("[router] listening: %s\n", a)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/nodes", rt.handleNodes)
	mux.HandleFunc("/route", rt.handleRoute)
	go http.ListenAndServe("0.0.0.0:8090", mux)

	<-context.Background().Done()
}
