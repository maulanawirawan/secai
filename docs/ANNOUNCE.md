# Announcement drafts

Copy you can paste when you want to share secai. Nothing here overstates what
the tool does. Check the numbers before posting, and post only where it is
welcome: r/netsec wants technical content, not a product page, so link the
verification write-up there and not the repository front page.

---

## Show HN

**Title:** Show HN: Run Sigma rules on Windows event logs in plain Python

**Text:**

I wanted to look through .evtx files with Sigma rules without installing a
stack or a binary, so I wrote an event log reader and a rule engine using only
the Python standard library.

    uvx --from <wheel address from the release page> secai demo

The part I would like to talk about is testing. My own fixtures had the same
mistake as my code: an XML namespace that Windows does not use. Every test was
green, and a real DCSync event gave "0 findings". So now the reader is compared
with what Windows renders (509 of 509 events identical) and the rules with the
sample logs the Sigma project publishes (474 of 474 hit). The write-up also says
what that does not show, for example false positives.

It is slower than compiled hunters: fine for one host or one incident, not for a
data lake. The same package has web checks that carry their own control, and
offline triage for cloud, identity and supply chain exports.

Apache 2.0. I would be glad about logs it reads wrongly.

Repo: https://github.com/maulanawirawan/secai

---

## r/netsec, or a blog post

**Title:** Your fixtures share your mistakes: testing an EVTX parser against
Windows itself

**Link:** https://github.com/maulanawirawan/secai/blob/main/docs/VERIFICATION.md

**First comment:**

Three of my log tools passed all tests and could not read a single real export,
because the fixtures repeated a wrong namespace. The write-up covers what I
compare with now (wevtutil output, the sample logs next to the public Sigma
rules, driver signatures, hives written by RegLoadAppKey), the script to repeat
it, and what stays untested.

---

## Short post

secai 0.5.0 runs Sigma rules directly on .evtx files. Plain Python, no
dependencies, any system.

474 of 474 public rules hit their own sample log. 509 of 509 events equal what
Windows renders.

Now Apache 2.0. https://github.com/maulanawirawan/secai
