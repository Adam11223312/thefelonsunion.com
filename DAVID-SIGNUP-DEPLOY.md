# David sign-up counter — deploy note (2026-12-11)

**Not deployed. No live submission made.** Parent/browser deploys after the
current no-dues deploy.

## What it is, honestly
A deterministic David rulebook endpoint in PHP (RB-FU-SIGNUP-1 v1) for
Hostinger shared hosting. It is **not** the promoted Rust build running on
the server — shared hosting cannot run that. Same design rules: David judges
first, fail-closed, one receipt per accepted sign-up, hash-chained ledger,
private record, public count only.

## Files for `public_html`
- `index.html` — Numbers Clock gains "Union sign-ups on the record", polled
  every 5 seconds, count only.
- `join.html` — 14 needs checkboxes, cold/shelter tonight, SNAP help,
  contact consent, honeypot. On success: receipt, warming list and/or SNAP
  steps where relevant, needs FIRST, then all resources, and an
  "Ask the union to connect me" button on every resource.
- `david-signup.php` — the gate (GET = count only; POST = sign-up or
  consented referral request).
- `david-resources.php` — 40 category entries from the 2026-12-11 verified
  list (Lifeline excluded: secondary source only).
- `david-actions-data.php` — Community Shelter Board warming centers
  (checked 2026-12-11) and official Ohio SNAP steps.

## Private storage
Created automatically **outside** `public_html` at `../david-private`
(0700; files 0600): `signups.jsonl`, `actions.jsonl`, `rate.json`,
`david.key`, `mail-failures.jsonl`. If the endpoint is not in a folder named
`public_html`, or that private folder cannot be made/written, it refuses
everything rather than store people's information web-readable.
**Never copy `david-private` into GitHub or `public_html`. Back it up
privately — losing `david.key` makes the chain unverifiable and the gate
will fail closed.**

## Rules (fail-closed)
HTTPS, same-site Origin, JSON ≤16 KB, rate limit 30/hour and 80/day per
hashed address (address itself never stored), honeypot, form timing, contact
consent required, name/phone/email/city/interest/reach/needs/note validated,
duplicate phone or email refused without saying which, whole hash chain
verified before every read or write. Receipts FU-0001, FU-0002, …

## Contact and actions
- Email given: immediate welcome email — receipt, urgent numbers, warming /
  SNAP where relevant, needs first, then all resources, honest gaps.
- Officers emailed immediately: rickycooper061@gmail.com, CC
  mobilemechanic00123@gmail.com and Yfte@trustactions.pro.
- Phone only: flagged "IMMEDIATE FOLLOW-UP (phone only)". **No SMS service
  is set up — David cannot text or call anyone.** An officer must do it.
- Cold/shelter: urgent action ledgered, Homeless Hotline 614.274.7000 and
  the warming list given. **No bed is guaranteed.**
- SNAP: official Ohio portal
  https://ssp.benefits.ohio.gov/apspssp/ssp.portal , phone 1-844-640-6446,
  guided checklist. **No SSN, password or PIN is collected, and the union
  does not submit the government application** — the person submits it
  themselves (an officer can sit with them and help).
- Referrals: token-authenticated, consent required, every request ledgered.
  **No resource in the verified list publishes a referral email**, so
  nothing is emailed to a resource; officers get an immediate follow-up task
  and the person gets the resource's direct official phone/link.
- No dues, no payment, no job/bed/voucher/benefit promised.

## Before calling it live (deploy checklist)
1. PHP 8.x with mbstring on the domain; upload the five files above.
2. Confirm `contact@thefelonsunion.com` exists as a Hostinger mailbox —
   PHP `mail()` commonly fails or lands in spam without a real domain
   mailbox and SPF/DKIM. This is the biggest live risk.
3. Open `https://thefelonsunion.com/david-signup.php` — expect
   `{"ok":true,"count":0}` and `../david-private` created outside public_html.
4. One authorized test sign-up with an officer's own contact details:
   receipt FU-0001, welcome email arrives, Coop/Adam/Cash email arrives,
   count on the home page becomes 1. Decide with Adam whether that test
   record stays (the chain is append-only; removing it means starting the
   private folder over before real sign-ups).
5. Confirm `david-private` is not reachable by URL and not in any backup
   that gets shared.

## Limits
- Email is PHP `mail()` — accepted by the server is not proof of delivery;
  failures are logged in `mail-failures.jsonl`, and the ledger remains the
  record.
- Whole-chain verification on every request is right at this scale and will
  need a checkpoint design if sign-ups reach many thousands.
- Rate limiting by address can slow a shelter or library sharing one
  address (30/hour); the phone number is always shown.
- Resource hours, waitlists and eligibility change; warming list is the
  2026-12-11 CSB list (West site listed opening 12/15/26).
- Form timing/Origin checks slow bots; they are not a captcha.

## Insurance and the officer queue (added 2026-12-11)
- Sixth file for `public_html`: `david-officer-queue.php`.
- Insurance/Medicaid checkbox (also shown when Health is checked): Ohio
  Medicaid through the official Ohio Benefits portal, 1-844-640-6446,
  Consumer Hotline 800-324-8680; HealthCare.gov Marketplace; Medicare
  1-800-633-4227. No SSN, password, PIN or member ID collected; the person
  applies themselves; coverage is never promised. Request ledgered.
- Every sign-up is assigned to **Ricky Cooper (Coop)** as resource officer by
  default, until resource officers are named, and he is emailed immediately
  (CC Adam and Cash) with the queue place.
- Private queue: filing order = receipt sequence, never rearranged; urgent
  and phone-only flagged in place; needs, SNAP/insurance asks and referral
  actions shown. Read-only in v1 — no "done" button yet.
- Access: HTTPS plus a long officer key in `../david-private/officer.key`,
  created on first visit, never in GitHub or a URL, 10 guesses an hour.
  An officer reads it once in Hostinger File Manager and keeps it in a
  password manager. Anyone with that key can see everyone's information —
  treat it like the keys to the office, and rotate it by deleting the file
  in File Manager and visiting the queue again.

## In-line lists and donations (added 2026-12-11)
- Extra files for `public_html`: `david-lines.php` and `donations.html`.
  Upload them with the changed `index.html`, `join.html`, `david-signup.php`
  and `david-officer-queue.php`. `david-resources.php` and
  `david-actions-data.php` are unchanged.
- Lines are derived from what each person actually checked, so the live
  FU-0001 record needs no migration: shelter tonight/warming, jobs, SNAP,
  insurance/Medicaid, housing, and every other wheel need. Each line keeps
  filing order; urgent is flagged in place. The success screen and welcome
  email show the person's place in each line they picked, with no promise of
  a job, bed, benefit, coverage or voucher.
- Officer queue now starts with counts and a table for every line, then
  donation offers, then the full sign-up record.
- `donations.html`: FELONS UNION FOUNDATION INC, 501(c)(3), donations may be
  tax-deductible to the extent allowed by law; money, items, vehicles, work
  clothes/boots and tools. **No payment button, bank numbers or personal
  Cash App.** Online giving waits for the union's own account link.
- Donation intent goes through David (`donation_intent`): same HTTPS/Origin/
  rate-limit/honeypot/timing/consent checks, private hash-chained
  `../david-private/donations.jsonl`, DON-0001 receipts, officers emailed.
  Card/bank/account-number shaped text is refused. No payment is taken, and
  the public sign-up count still counts sign-ups only.

## Name and number only (Adam, 2026-12-11 night — supersedes the above on sign-up)
- Adam: "take away everything on signup except name and number" and "don't
  have them connected to anything else." Sign-up (RB-FU-SIGNUP-1 v2) is
  **name + phone number only**, plus submit and the no-dues note. No
  checkbox — the page says plainly "By signing up you agree we can contact
  you." No resources list, needs, lines, SNAP, insurance or referral on
  sign-up; the referral action is removed and `david-lines.php`,
  `david-resources.php`, `david-actions-data.php` are no longer used by the
  endpoint or the officer list (they can stay on the server or be deleted).
- Kept: receipt, instant public count, duplicate-phone check, hash-chained
  private ledger, honeypot, rate limit. **The form-timing trap is gone** —
  filling in two boxes fast no longer rejects a person.
- Name and number are emailed to **Coop, rickycooper061@gmail.com**,
  immediately, CC Adam and Cash. Officer list is one list in filing order,
  name and phone only, then donation offers.
- Existing v1 records (live FU-0001, FU-0002) stay in the ledger untouched
  and still count; duplicate check covers their phone numbers.
- Donations page and `donation_intent` unchanged.
- Deploy: `join.html`, `david-signup.php`, `david-officer-queue.php`.
