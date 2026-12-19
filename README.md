# OURCOMPUTE — service

The cloud side of [OURCOMPUTE](https://ourcompute.org) — *free AI for all. forever.*
The site, the coordination backend, the libp2p relay that reaches the community's
machines, and the deploy stack. Inference itself runs on the contributors'
hardware — see the [clients repo](https://github.com/ourcompute/clients).

## Layout

- `site/` — the public site (S3 + CloudFront)
- `lambda/` — the coordination backend (`app.py`) and the streaming function (`stream.mjs`)
- `router/` — the libp2p relay that pushes tasks to nodes
- `mail/` — the support-mail helper (SES + S3)
- `deploy.sh` + `template.yaml` — the AWS stack

## Deploy

Run `deploy.sh` on the deploy box with the AWS CLI configured. Account-specific
values and secrets live in `secrets.env` (gitignored); OAuth clients go in
`lambda/oauth_config.json` (see `lambda/oauth_config.example.json`).

MIT licensed.
