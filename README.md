# Chaotic sign-in for Frappe and ERPNext

Sign in with two proofs that answer the same one-time challenge:

- a zkSNARK proof of knowledge of a password that never leaves the browser, and
- a TPM 2.0 quote from an enrolled Windows PC, including its boot measurements.

The app talks to the Chaotic authority (the FastAPI service in the main
repository). Browsers never talk to the authority directly.

## Setup

1. Site config:
   - `chaotic_api_url`: the authority's address (an HTTPS tunnel is fine).
   - `chaotic_api_key`: the same value as `CHAOTIC_API_KEY` on the authority.
2. The authority's `CHAOTIC_SITE_ORIGIN` must be the address users type to reach
   this site.
3. Configure outgoing email: device setup is by emailed one-time link.
4. Deploy this app and migrate. Migrating erases the old `chaotic_g0` and
   `chaotic_y` values from User records.

`public/zk/` and `public/agent/` are generated from the main repository with
`scripts/setup_snark.ps1` and `scripts/build_agent_package.py`.

## Use

- An administrator creates the user. There is no public signup.
- `/chaotic-devices`: set up a PC, revoke one, or reset the password.
- `/login`: sign in (the old `/chaotic-auth` address redirects here).
- `Administrator` cannot use Chaotic sign-in.
