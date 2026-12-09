# Bookvyo

Open source scheduling with a spam gate. One link, the right host, booked.

Bookvyo is a Calendly-style booking page that screens people before they reach your calendar. It runs on Cloudflare Workers with a D1 database and a KV namespace. There is nothing else to host.

- Hosted version: [bookvyo.com](https://bookvyo.com), $9 a month for any team size
- Self-hosted: free, MIT license, every feature included

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Danishdude45/bookvyo)

## What it does

- **A gate on every link.** Bot check (Cloudflare Turnstile), rate limits, a block list for emails, domains and IPs, and an optional 6-digit email code before a booking is confirmed.
- **Google and Microsoft 365 calendars.** Reads busy times and adds each booking with a Meet or Teams link.
- **Teams.** Invite people, each connects their own calendar and sets their own hours. Per meeting type you choose who gets the meeting: balanced round robin or a priority order, and whether guests can pick a person. Every member also gets a personal link (`/yourname/30min`) that books only them, and only the workspace owner can change the team link. Renamed links forward to the new one.
- **Workspaces.** Run several companies under one login.
- **Branding.** Your logo, light or dark booking pages, a custom link preview. The logged-in workspace also has a dark and a light look.
- **Emails.** Confirmation, then reminders 24 hours and 1 hour before, sent through your own [Resend](https://resend.com) account. Guests cancel or reschedule from one link.

## Deploy with one click

1. Click the **Deploy to Cloudflare** button above. Cloudflare copies this repo to your GitHub account, creates the D1 database and the KV namespace, runs the database migration and deploys the Worker.
2. When asked, fill in the settings:

| Setting | Required | What it is |
| --- | --- | --- |
| `PUBLIC_BASE` | yes | The public address of your Bookvyo, no trailing slash, for example `https://book.yourcompany.com`. Used in emails and calendar sign-in. |
| `ENC_KEY` | yes | Any long random string. Encrypts calendar tokens and your Resend key. Do not change it later. |
| `SETUP_TOKEN` | yes | Any long random string. Used once to create the owner account. |
| `TURNSTILE_SITEKEY` / `TURNSTILE_SECRET` | no | A Cloudflare Turnstile widget for the bot check. Leave both empty to turn the bot check off. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | no | A Google OAuth client, to connect Google Calendar. |
| `MS_CLIENT_ID` / `MS_CLIENT_SECRET` | no | A Microsoft Entra app, to connect Microsoft 365 calendars. |

3. Open `https://YOUR-ADDRESS/setup?token=YOUR_SETUP_TOKEN` and create the owner account. The setup link stops working after that.
4. In the workspace, go to Settings, Email, and add your Resend API key and From address. Booking pages cannot send confirmations until this is done.

## Calendar sign-in

Set the redirect address in each provider to match your `PUBLIC_BASE`:

- Google: `https://YOUR-ADDRESS/oauth/google/callback`
- Microsoft: `https://YOUR-ADDRESS/oauth/microsoft/callback`

Google needs the Calendar API enabled, with the `calendar.events` and `calendar.freebusy` scopes. Microsoft needs `User.Read`, `Calendars.ReadWrite` and `offline_access`.

## Deploy by hand

```sh
git clone https://github.com/Danishdude45/bookvyo && cd bookvyo
npm install
npx wrangler d1 create bookvyo            # add the database_id to wrangler.jsonc
npx wrangler kv namespace create KV       # add the id to wrangler.jsonc
# set PUBLIC_BASE (and TURNSTILE_SITEKEY if you use it) in wrangler.jsonc
npx wrangler secret put ENC_KEY
npx wrangler secret put SETUP_TOKEN
npm run deploy                            # applies migrations, then deploys
```

Optional secrets are set the same way: `TURNSTILE_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET`.

A scheduled job runs every 5 minutes. It releases unconfirmed holds and sends the reminders.

## Running it as a paid hosted service

Leave this off for your own use. To charge for workspaces the way bookvyo.com does:

- Set the variable `HOSTED` to `1`. This opens public sign-up at `/signup` with a 14 day trial and adds a Billing tab in Settings. Booking pages pause when a trial ends without a subscription.
- Set the variable `STRIPE_PRICE` to the ID of a recurring Stripe price.
- Set the secrets `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET`.
- In Stripe, add a webhook endpoint at `https://YOUR-ADDRESS/api/stripe/webhook` for `checkout.session.completed`, `customer.subscription.updated` and `customer.subscription.deleted`.

Workspaces created before `HOSTED` was turned on stay free.

## What is in this repo

- `src/worker.js` is the whole app as one built Worker file. The server code is readable. The browser scripts inside it are minified.
- `migrations/` holds the database schema.
- `wrangler.jsonc` declares the database, the KV namespace, the schedule and the settings.

## Known rough edges for self-hosters

- The home page at `/` is the Bookvyo marketing page, including a walkthrough video that is stored on bookvyo.com's own KV and will not play on your copy. Your booking pages and workspace are unaffected.
- The privacy page names the Bookvyo contact address. Change it in `src/worker.js` if you host this for others.

## License

MIT
