# More combosquat words (feature #9)

Row 9 of `2026-11-29-feature-research.md`. Help-desk voice phishing and fake-recruiter lures use
names the current list misses.

## Change

`WORDS` in `app/src/services/watch/permute.js` gains: sso, okta, myapps, helpdesk, servicedesk,
ticket, vpn, hr, careers, jobs, recruit, onboarding, payroll. This is the only dictionary: the
dnstwist worker runs without one, so the Python side does not change. This replaces the word list
in section 7.4 step 1b of the v2 design.

## Candidate budget

| Protected domain's TLD         | Before | After |
| ------------------------------ | ------ | ----- |
| com, net, org, co, io or app   | 120    | 276   |
| anything else (for example uk) | 140    | 322   |

A test holds the worst case at 350 or fewer. Past that, adding a word is a deliberate decision to
raise the budget. There is no runtime cap, because a cap would drop words without saying so.

Cost per cycle: at most 182 more A lookups (50 in flight). MX, NS, RDAP and page fetches only
happen for names that resolve, and RDAP stays capped at 50 per cycle.

## Calls made

- Joiners and TLDs are unchanged. Every new word is joined with `-` and with nothing, like the old
  ones, including the short `hr`.
- `app/` only. The legacy `backend/` has no combosquat list.

## Effect on domains already being watched

On the first cycle after this ships, new-word names look new to the diff:

- A name already registered raises `new_lookalike` and `dns_live`. If RDAP shows it was registered
  more than a year ago, the existing stale rule keeps both low.
- A name nobody registered, but whose similarity is 0.7 or more, raises a medium `new_lookalike`
  once. `diffDomain` already does this for the old words and for dnstwist permutations. For
  `acme-corp.com`, 27 of the 156 added names pass the threshold; for `acme.com`, 4.

The second point is existing behaviour in `diff.js`, a shared file, and is left as a follow-up.
