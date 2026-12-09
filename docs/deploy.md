# Deploying NeighborhoodShield

The app is one Streamlit program with no database and no stored customer data, so it needs only a small web
service. Requirements for the hosted version: a **stable, secure URL** and a **total budget of $100**.

## Recommended: Render + your own domain

| Item | Cost | Notes |
|---|---|---|
| Render "Starter" web service | about $7 a month | Always on, free HTTPS, custom domains. About 14 months fits the $100 budget. |
| Domain (for example `yourname.com`) | about $10 to $20 a year | Optional for the budget if paid personally. The app lives on a subdomain such as `shield.yourname.com`. |

Check current prices on each provider's pricing page before paying; they change.

### Steps

1. **Create a Render account** at render.com and connect it to the GitHub account that owns the repository.
2. **New > Blueprint**, pick the `NeighborhoodShield` repository. Render reads [`render.yaml`](../render.yaml) and
   creates the `neighborhoodshield` web service with the right build and start commands, Python version, health
   check, and production settings.
3. **Add a payment method** and confirm the Starter plan. The first deploy takes a few minutes; the app is then at
   `https://neighborhoodshield.onrender.com` (or a similar name Render shows).
4. **Connect your domain:** in the service's **Settings > Custom Domains**, add `shield.yourname.com`. Render shows a
   DNS record to create. At your domain registrar, add a **CNAME** record:

   | Type | Name | Value |
   |---|---|---|
   | CNAME | `shield` | the `onrender.com` address Render shows |

   Render issues the HTTPS certificate on its own once the record is live (usually minutes, up to a day).
5. **Turn on auto-renew** for the domain, so the address never lapses.

After this, every push to `main` redeploys. CI runs the full test suite on the same push; if CI fails, fix it before
sharing the new version.

### What the production settings do

Set in `render.yaml`, so local runs keep the developer defaults:

| Setting | Why |
|---|---|
| `STREAMLIT_CLIENT_SHOW_ERROR_DETAILS=none` | Owners see a plain error message, never a traceback with internal details. |
| `STREAMLIT_CLIENT_TOOLBAR_MODE=minimal` | Hides the developer menu and the "Deploy" button. |
| `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false` | No usage statistics sent to Streamlit. |
| `healthCheckPath: /_stcore/health` | Render restarts the service if it stops answering. |

Already in [`.streamlit/config.toml`](../.streamlit/config.toml): 5 MB upload limit, XSRF protection (Streamlit's
default), light theme.

## Free alternative: Streamlit Community Cloud

Good for a demo link at no cost: sign in at share.streamlit.io with GitHub, choose the repository, branch `main`,
file `app/streamlit_app.py`, and Python 3.12. Limits: the address is `*.streamlit.app` (custom domains are not
supported), and the app sleeps after a period without visitors, so the first visitor waits for it to wake up.

## Before sharing the link

- Run the app once from the live address: answer the Quick Check, open Results and Planner, download the PDFs.
- Try the email domain check with `example.com` (the host must allow outbound DNS; Render does).
- Confirm the self-assessment statement shows at the bottom of every page.

## Handover

If ChiEAC later wants the app under its own domain, point a new CNAME at the same Render service and add it under
Custom Domains; keep the old address as a redirect for a while so printed links keep working.
