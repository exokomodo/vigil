# Homepage Deployment

`https://vigil.exokomodo.com` serves [`site/`](../site/) from the DigitalOcean droplet managed in [`exokomodo/iac`](https://github.com/exokomodo/iac), using nginx.

Pushes to `main` that change the site, the nginx config or the `Makefile` run [`deploy-site.yml`](../.github/workflows/deploy-site.yml). It connects to the droplet as `exokomodo`, installs any missing packages, and runs `make deploy` in `/srv/vigil`. To do the same by hand on the droplet:

```bash
make -C /srv/vigil deploy         # update to main, publish, reload nginx
make -C /srv/vigil deploy/doctor  # check the prerequisites
```

Edit the nginx config in [`etc/nginx/`](../etc/nginx/), not on the droplet. Every deploy overwrites the installed copy.

## First-time setup

1. The `production` GitHub environment needs the secret `VPS_SSH_PRIVATE_KEY` and the variable `VPS_KNOWN_HOSTS` (`vigil.exokomodo.com ssh-ed25519 <host public key>`). The matching public key goes in `~exokomodo/.ssh/authorized_keys` on the droplet.
2. Run the "Deploy site" workflow. The site is then served over HTTP.
3. On the droplet, run `make -C /srv/vigil deploy/tls` once to issue the certificate and switch to HTTPS. Certbot renews it from then on.

Rebuilding the droplet removes the deploy key and the certificate and changes the host key, so repeat all three steps afterwards.
