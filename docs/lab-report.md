# Stage 6 lab report

Lab: AD-LAB.LOCAL @ 192.168.10.38 (AD-Server-01.ad-lab.local), MIT Kerberos
client tooling on this host. Accounts: `ad-test-low` (low privilege) and
`administrator`. Password sourced from `FAULI_LAB_PASSWORD`, never logged.

## Gate 1 — ccache interop with genuine MIT-written v4 files: FINDING

Fresh `kinit` per account into separate ccaches
(`/tmp/lab-low.ccache`, `/tmp/lab-admin.ccache`), plus the overseer's
original `/tmp/krb5cc_0`. All three are real MIT `kinit` outputs
(`klist` reads them).

Ground truth per file (MIT `klist -e`, cross-checked by an independent
Python walker that traverses each file to EOF using the published MIT
grammar):

| file | principal | sname | enctype | key | ticket |
|---|---|---|---|---|---|
| lab-low | ad-test-low@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 (aes256-cts-hmac-sha1-96) | 32 B | 1222 B |
| lab-admin | administrator@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 | 32 B | 1256 B |
| krb5cc_0 | administrator@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 | 32 B | 1256 B |

(`enctype list`: exactly one enctype per credential — MIT v4 stores one
keyblock, no repetition; the 1a5fd54 single-enctype reading is confirmed
correct by the walk.)

Observed via Fauli `parseCcache`: **`InvalidCcacheFormat` on all three
files.** Expected: successful parse with the fields above.

### Root cause

MIT's published grammar (`keyblock ::= enctype (16 bits) data`,
`data ::= length (32 bits) value`) gives the key data a **32-bit** length.
Fauli's reader (`ccacheReadKeyBlockV4`) and writer
(`writeSessionKeyBlock`) both use **16-bit** key lengths. On a real file
the reader consumes 2 bytes too few at the keyblock, desyncs every
subsequent field, the credential scan aborts with no credentials found,
and `parseCcache` returns `InvalidCcacheFormat`.

Blast radius is bidirectional: `klist FILE:/tmp/fauli-written.ccache`
(Fauli `writeCcache` output) fails with `Bad format in credentials
cache`. MIT tools cannot read what Fauli writes either.

Why the suite missed it: the v4 golden fixture keyblock is
`0012 0020 5555…` — a 16-bit length, i.e. the fixture encodes the same
16/32-bit deviation as the reader. The MIT-derived fixtures were built
from the grammar doc but with the wrong field width, so reader, writer
and fixtures are mutually consistent and only real MIT files expose it.
This is exactly the fixture-circularity risk the interop gate existed to
catch.

Secondary observation: real `kinit` files carry a
`X-CACHECONF:/krb5_ccache_conf_data/pa_type/…` config credential before
the TGT (179-byte record, zero-length keyblock, 1-byte ticket). The
reader's config-skip path anticipates that shape and was never reached
because the desync happens first; it will need re-verification after any
keyblock-width fix.

No production edits made (Stage 6 rule). Fix belongs to a follow-up: one
constant-width change in reader + writer, plus fixture keyblock repair —
three wire pins assert the 16-bit shape and will need re-pinning to
32-bit-correct values.
