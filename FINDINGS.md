# Findings

Every finding below is pinned by at least one test that asserts what the RFC
says. Those tests carry `[Category("KnownIssue")]` and a `Finding` property with
the ID, so the merge gate stays green while they stay red. When a fix lands,
the test turns green, the nightly reports it as "now passing", and the tag
comes off — the `Finding` property stays, so the test still says which finding
it guards.

First measured against **Hermod `8af03484`** (Styx `fc2aeddb`), 2026-10-03; line numbers
refer to that revision, under `libs/Hermod/Hermod/SMTP/`. Pinned to **Hermod `80882a4e`**
(Styx `a47587d9`, MetrologicalCBOR.NET `b04572d8`, TOTP.NET `e19a7f1c`), which closes every finding of all
two hundred and seventy-eight rounds and of the follow-up E-14 to E-16. The second round (S-18 and on,
C-8 and on) comes from the observations the
first one left without a test; its line numbers refer to `96a8048d`. The third (O-1 and
on, C-11) tests `SMTPOutboundClient`, the relay side, which the first two did not test at
all; its line numbers refer to `d2d608d2`. The fourth (D-, M- and N-) tests what the
relay owes beyond delivery: the reports to the sender (DSN), MTA-STS and DANE; its line
numbers refer to `306f2d59`. The fifth (V- and P-) tests what Hermod's SMTP gained
between `bbbf88b6` and `4b8be28a` - SPF, DKIM and DMARC on inbound mail, DNS blocklists,
recipient checks, the AUTH configuration, submission to the application, outbound mail to
public addresses only, smart host credentials, DKIM signing, the file queue after a crash
and the certificate chain; its line numbers refer to `4b8be28a`. The sixth (A-, R-, T-,
Q-, L-, V-3 and V-4) tests the parts of Hermod's SMTP no round had tested: ARC (RFC
8617), the DMARC reports (RFC 7489 §7), TLS reporting (RFC 8460), MT-PRIORITY (RFC 6710)
and the connection and recipient limits; its line numbers refer to `287d1c43`, under
`libs/Hermod/Hermod/SMTP/`. The seventh (E-, I-, K- and G-) tests what of Hermod's mail
code no round had tested, none of it changed since: MIME and the message format as Hermod
builds and reads mail (RFC 2045 to 2047, 2231, 5322), the reports that arrive (DSN,
DMARC, TLS-RPT), message disposition notifications (RFC 8098), PGP/MIME (RFC 3156) and
the Public Suffix List under DMARC; its line numbers refer to `72c2366d`. E-14 to E-16
follow it up: what the older `EMail.Parse` makes of a Content-Type that is not written in
lower case, as the MIME reader would read it, seen while fixing the MDN findings; their
line numbers refer to `0504586f`. The eighth (V-5 and on, O-9 and on, P-2 and P-3) tests
what of SPF, DKIM and the way to the next hop the earlier rounds took for granted: how
check_host() comes to its result (RFC 7208 §4 to §6), what a DKIM verifier checks of a
signature and its key record before it hashes anything (RFC 6376 §6.1, RFC 8301), how the
relay finds its MX hosts (RFC 5321 §5.1), and the DKIM keys Hermod makes; its line
numbers refer to `887a8795`. The ninth (V-18 and on, S-20 and on, C-12 and C-13) tests
when a DMARC policy is applied at all (RFC 7489 §6.6.2, §6.6.3) and SASL in its details:
SCRAM-SHA-256 on both sides (RFC 5802, RFC 7677, RFC 4422 §3) and EXTERNAL (RFC 4422
Appendix A); its line numbers refer to `a687f198`. The tenth (S-28 and on, O-13 and O-14,
C-14, D-13) tests what RFC 5321 asks of a server beyond its commands, and of a client
beyond its dialogue: the trace fields and final delivery (§4.4), loop detection (§6.3),
the paths of MAIL and RCPT as the grammar of §4.1.2 has them - source routes, quoted
local parts -, HELP, EXPN and VRFY, the timeouts of the clients (§4.5.3.2), and SMTPUTF8
in ORCPT and in bounces (RFC 6533), and the ORCPT the relay writes (RFC 3461 §4.2); its
line numbers refer to `1e2e04d9`. The eleventh (O-15 and on, C-15 and on, S-35 and on,
V-23 and on) tests how the two clients read a reply code - by its first digit, as RFC
5321 §4.2.1 has it, and 552 to RCPT as §4.5.3.1.10 has it - and internationalized domain
names wherever Hermod meets one: in the DNS lookups of the relay, of SPF, DKIM and DMARC
(RFC 6531 §3.2, RFC 8616), in the local domains of the server, and in the names the
server and the clients give themselves (RFC 6531 §3.7.1); its line numbers refer to
`a9d149de`. The twelfth (S-37 and on, O-19 and O-20, C-17 and C-18) tests SMTP AUTH
beyond its dialogue (RFC 4954 §4 to §6): how long a SASL response may be (RFC 4616 §2),
the base64 it is written in, how an exchange ends, a user store that cannot be asked, the
AUTH parameter the relay owes a smart host it signed in to, and the initial response and
the challenges of the two clients; its line numbers refer to `21fe948d`. The thirteenth
(S-41 and S-42, O-21 and O-22) tests the edges of a session: what a server says when it
is stopped (RFC 5321 §3.8), a parameter that may be given once given twice (RFC 3461
§4.5, RFC 1870 §6), and a next hop that refuses the session - at the first of its MX
hosts, or at one of its addresses (RFC 5321 §3.1, §5.1, RFC 7504 §3); its line numbers
refer to `63e6df5c`. The fourteenth (O-23 and on, D-14 and D-15, C-19) tests REQUIRETLS
(RFC 8689) beyond the option itself: which MX hosts a message that requires TLS may go to,
what follows when one cannot take it, a bounce that carries the option and the bounce of a
message that does, the TLS-Required header field, and the option as the submission client
gives it; its line numbers refer to `efbaf986`. The fifteenth (S-43 to S-47) tests the
header fields the server writes into a message: Authentication-Results - what it keeps of
those the message brought along (RFC 8601 §5), and what it says SPF authenticated (§2.7.2)
- and the Received field of an SMTPUTF8 transaction (RFC 6531 §3.7.3); its line numbers
refer to `5fed035a`. The sixteenth (C-20 and C-21) tests SMTPUTF8 as the submission client
uses it: an internationalized message to a server without SMTPUTF8 (RFC 6531 §3.2, §3.5),
and the parameter with a message that does not need it (§3.4); its line numbers refer to
`44ad353b`. The seventeenth (C-22 to C-24) tests DSN as the two clients ask for it when an
application hands them a message - the submission client, and the relay by
`MailSender.SendDirectAsync`: ENVID as xtext (RFC 3461 §4, §4.4), RET and NOTIFY=NEVER as
the caller gave them (§4.1, §4.3); its line numbers refer to `98fa0297`. The eighteenth
(S-48 to S-50) tests the store a server keeps local mail in when it is given none of its
own, `FileMailStorage`: what it writes on top of a message (RFC 5322 §2.2, RFC 5321 §4.4),
and a valid message it cannot keep (RFC 5322 §3.6.4); its line numbers refer to `1544d14a`.
The nineteenth (R-8 to R-12, T-5 and T-6) tests where the two reporters send a report and
what the DMARC failure report says of the message: the mailto URIs of rua and ruf (RFC
7489 §6.2, §6.4, RFC 8460 §3, RFC 6068 §2), and the fields of the failure report that come
from DNS and from the session (RFC 6591 §4, RFC 5965 §3.5); its line numbers refer to
`a95ddebc`. The twentieth (E-17 to E-21) tests the parts an HTML mail refers to, and what a
part is for: the Content-ID, a msg-id that a cid: URL names (RFC 2045 §7, RFC 5322 §3.6.4,
RFC 2392), multipart/related and its type and start (RFC 2387), and Content-Disposition
(RFC 2183) - as `MimeAttachment` and `MimeMultipart` write them and `MimeMessage` reads
them; its line numbers refer to `67cf52e5`. The twenty-first (E-22 to E-25) tests what
an answer takes from the message it answers and the list it came through: the subject of a
reply (RFC 5322 §3.6.5), List-Post as `MailReplies` reads it and the older builder writes
it (RFC 2369 §2, §3.4), and the mailto URL in it (RFC 6068 §2); its line numbers refer to
`cb9c13c1`. The twenty-second (E-26 to E-29) tests what a part is when the reader does not
know its subtype, and the message a message carries: a text (RFC 2046 §4.1.4) and a message
(§5.2.4) of a subtype the reader does not know, message/global for an attached message with
UTF-8 in its header (RFC 6532 §3.7), and what 7bit and 8bit promise of its octets (RFC 2045
§2.7, §2.8, §6.2) - as `MimeMessage` reads them and `MimeAttachedMessage` writes them; its
line numbers refer to `45315aa7`. The twenty-third (O-28 to O-31) tests when the relay tries
again, and how many copies it sends - the sending strategy of RFC 5321 §4.5.4.1: the delay
before a destination that failed is tried again, the retry interval, the parameters of the
retry algorithm, and one copy for the recipients of one domain - as `QueueProcessor` and
`RetryCalculator` retry and the server queues what it relays; its line numbers refer to
`0a93a6fb`. The twenty-fourth (C-25, C-26, O-32, O-33) tests binary data on the wire - a
line of more than 998 octets, a NUL (RFC 2045 §2.7 to §2.9) - and BODY=BINARYMIME over BDAT
(RFC 3030 §3), as `SMTPSubmissionClient` and `SMTPOutboundClient` send a message; its line
numbers refer to `e7ab2253`. The twenty-fifth (R-13, R-14, K-11) tests the reports Hermod
sends in answer to a message: a DMARC failure report in answer to an ARF report (RFC 6650
§6), what Auto-Submitted says of a failure report (RFC 3834 §5.2), and the MDNs for a
recipient named twice (RFC 8098 §2.1); its line numbers refer to `83b63bb0`. The
twenty-sixth (D-16, D-17) tests what the relay's reports say of the next hop: the
Diagnostic-Code of a multi-line reply (RFC 3461 §9.2), and the Remote-MTA of a next hop
known by its address (§9.3); its line numbers refer to `0aec4e4a`. The twenty-seventh
(S-51, S-52) tests the sizes of RFC 5321 §4.5.3.1 on the server - a domain of 255 octets, a
path of 256, a reply line of 512 - and what it makes of a name or a path longer than they
allow: the header lines it writes of it (RFC 5322 §2.1.1), and the reply that repeats it;
its line numbers refer to `0aa5a6e6`. The twenty-eighth (S-53 to S-55) tests the BDAT
command as RFC 3030 §2 writes it, and the commands between two chunks of one message: an
argument outside its grammar, a size the server cannot read, a RCPT after the first chunk;
its line numbers refer to `69096a60`. The twenty-ninth (S-56 to S-58) tests what RFC 6409
asks of the server as the Message Submission Agent - a client signed in on the submission
port, its message relayed or delivered by the server itself, not handed to an application:
the header fields RFC 5322 requires, a Message-ID, and an envelope of fully qualified
domains; its line numbers refer to `75f0dca0`. The thirtieth (V-26 to V-28) tests the tags
of a DKIM-Signature and of a key record as the verifier of inbound mail reads them (RFC 6376
§3.2, §3.5, §3.6.1): the canonicalization a c= tag of one name stands for, a tag named twice,
the version tag of a key record; its line numbers refer to `69e68e20`. The thirty-first
(V-29, V-30, A-6, P-4, P-5) tests white space as DKIM has it (RFC 6376 §2.8, §3.4, §3.5), on
both sides and in ARC (RFC 8617 §4.1.2): what the relaxed canonicalization deletes - WSP, and
nothing else -, white space in bh=, and the c= tag of an ARC-Message-Signature and of the
signer's configuration; its line numbers refer to `ac089d71`. The thirty-second (V-31,
V-32) tests the results of a DKIM signature that neither passes nor fails its verification
(RFC 6376 §6.1.1, §6.1.2, RFC 8601 §2.7.1) - a key that could not be retrieved, a signature
that could not be evaluated - and what DMARC makes of them (RFC 7489 §6.6.2); its line numbers
refer to `1105a05e`. The thirty-third (P-6, A-7) tests the header fields the DKIM signer and the
ARC sealer sign (RFC 6376 §5.4, §5.4.2, RFC 8617 §4.1.2): From among them whatever the
configuration names, a field named once more than it occurs, a field that occurs twice, a field
the message lacks; its line numbers refer to `31854e6b`. The thirty-fourth (V-33 to V-35) tests
the values of the optional tags of a DKIM-Signature as the verifier reads them (RFC 6376 §3.5,
§6.1.1): t= and x=, l=, q=; its line numbers refer to `b0386737`. The thirty-fifth (V-36 to
V-38) tests the macros of an SPF record as check_host() expands them (RFC 7208 §7.1, §7.3): the
transformers, a "/" as delimiter, the "p" macro; its line numbers refer to `7ade4cd9`. The
thirty-sixth (T-7 to T-9, M-7) tests the TLS report on its way and what it says of an MTA-STS
policy that could not be had (RFC 8460 §4.3, §5.3), and a policy fetch that failed (RFC 8461
§3.3): the report mail under the TLS policies of the next hop, the result types of a policy
that could not be fetched or was not valid, the failure-reason-code, and how soon a policy
host is asked again; its line numbers refer to `ecc008c2`. The thirty-seventh (N-6, N-7)
tests the names DANE authenticates a next hop by (RFC 7672 §2.2.2, §3.2.2, §8.1): the TLSA
base domain of a smart host that is a CNAME, the name sent in SNI, and the reference
identifiers of a DANE-TA name check after an MX lookup that was not secure; its line numbers
refer to `1823f7af`. The thirty-eighth (N-8, N-9) tests DANE-TA(2) as the certification path
from the trust anchor RFC 6698 §2.1.1 asks for, the names of the server certificate (RFC 7672
§3.2.3), and an MX lookup whose answer does not validate (§2.1.2); its line numbers refer to
`b41e6dbe`. The thirty-ninth (S-59, O-34 to O-36, N-10, M-8) tests the address literals of RFC
5321 §4.1.3 - user@[192.0.2.1], user@[IPv6:2001:db8::1] -: their grammar on the server and in
the relay, the name the relay gives the host of one in SNI (RFC 6066 §3) and checks its
certificate against (RFC 9525 §6.2), and the policies that are a domain's alone, DANE (RFC 7672
§2.2) and MTA-STS (RFC 8461 §3.4); its line numbers refer to `5898fe30`. The fortieth (M-9 to
M-11, T-10) tests MTA-STS (RFC 8461) further: the media type of a policy and its parameters
(§3.2), the refresh of a cached policy before it expires (§3.3, §10.2), and the report of a
policy fetch that fails while a cached policy applies (§6); its line numbers refer to
`b8140b3c`. The forty-first (C-27, E-30) tests the case of what SMTP says (RFC 5321 §2.4):
keywords and values of the parameters in any case, the local-part of a mailbox kept as it was
given - on the server, in the relay, in its reports, in the submission client and in the
envelope the message builder gives - and the postmaster in any case (§4.5.1); its line numbers
refer to `80cc4873`. The forty-second (S-60, S-61) tests the DNS blocklists of RFC 5782 as the
server asks them: what an answer means - any A record, whatever its value (§6), a TXT record
without one (§2.1) - and a list that names 127.0.0.1, which no list may (§5): one that answers
every name; its line numbers refer to `5cd27ce2`, under `libs/Hermod/Hermod/SMTP/`. With it
came the first tests of the null MX (RFC 7505), which found nothing: the relay, its bounces and
SPF's mx mechanism. The forty-third (S-62, S-63) tests the opening of a session with HELO - the
reply that names the server (RFC 5321 §4.1.1.1), is one line (§3.2) and leaves no transaction
open - and the enhanced status code of a command line that is too long (RFC 3463 §3.6, RFC 4954
§6); its line numbers refer to `069722ed`, under `libs/Hermod/Hermod/SMTP/`. The forty-fourth
(V-39, V-40) tests the identities SPF checks (RFC 7208 §2.3, §2.4, §4.3): the HELO identity
beside the reverse-path, a domain of a single label, a malformed one; its line numbers refer to
`271cb978`, under `libs/Hermod/Hermod/SMTP/`. With it, the relay's fallback to HELO was tried
against a next hop that refuses EHLO: no parameter, no 8-bit message and no REQUIRETLS message
went to it, as none should. The forty-fifth (E-31, V-41) tests the addresses of RFC 5322 §3.4
as `MailAddressParser` reads them - the author of a message among them, the domain DMARC
evaluates (RFC 7489 §6.6.1): a quoted-string with the specials of §3.2.3 in it, as a
local-part, in an obsolete local-part of several words, and as a display-name; its line
numbers refer to `30b7453f`, under `libs/Hermod/Hermod/SMTP/`. The forty-sixth (A-8, A-9) tests
the signatures of an ARC set as DKIM's (RFC 8617 §4.1.2, §4.1.3, §5.2, RFC 6376 §6.1, RFC 8301
§3.2): the size of the key, the tags of its key record, the tags of the AMS and the AS that
RFC 6376 requires, and From among the fields the AMS signs; its line numbers refer to
`0c48eeaf`, under `libs/Hermod/Hermod/SMTP/`. With it, the verifier of DKIM was given the
Ed25519 signature of RFC 8463 Appendix A and verified it, as it should; and refused the same
under a key record of k=rsa, of h=sha1, or of an Ed25519 key of more than 32 octets. The
forty-seventh (A-10, A-11) goes on with ARC as DKIM: d= and s= in U-labels (RFC 8617 §4.1.4,
RFC 8616 §3), and the values of the tags t=, x=, l= and q= (RFC 6376 §3.5, §6.1.1); its line
numbers refer to `4fff7e59`, under `libs/Hermod/Hermod/SMTP/`. With it, the DKIM verifier was
given s= and i= in U-labels, i= in U-labels under d= in A-labels and the other way round, and an
i= with a local-part in UTF-8 - each passed, as it should. The forty-eighth (R-15, R-16) reads the
failure reports the server sends over the wire for what they say about the failure: the
Auth-Failure type of a DKIM failure report (RFC 6591 §3.3) and the SPF-DNS fields (RFC 6591
§3.2.6); its line numbers refer to `2434068d`, under `libs/Hermod/Hermod/SMTP/`. With it, the
SPF macros of a record were checked for their syntax, the fields of an ARF report for theirs,
and the Authentication-Results of a failure report for one method only - each as it should be.
The forty-ninth (O-37, O-38, D-18) tests what the queue does with a message for one of the
server's own domains since it stores it here (`LocalDelivery`): the Return-Path of the final
delivery (RFC 5321 §4.4), the give-up time of a message the mail store cannot take (§4.5.4.1,
§6.1), and the DSN of a message stored here (RFC 3461 §5.2.2, RFC 3464 §2.3); its line numbers
refer to `8d2b048d`, under `libs/Hermod/Hermod/SMTP/`. The fiftieth (R-17, R-18) reads what a record of
the aggregate report says of its messages (RFC 7489 §7.2, Appendix C): the DKIM signatures
evaluated, and why a disposition is not the policy published; its line numbers refer to
`23079ce1`, under `libs/Hermod/Hermod/SMTP/`. The fifty-first (V-42, R-19) tests a tag of the
DMARC record whose value is outside the syntax of RFC 7489 §6.4 - pct= with a sign, fo= with
values it does not have -, which §6.3 discards "in favor of default values (if any)"; its line
numbers refer to `ba8d6bb2`, under `libs/Hermod/Hermod/SMTP/`. The fifty-second (T-11, T-12,
R-20) tests what the reports say of DANE and of the time they cover: a secure TLSA RRset none of
whose records is usable (RFC 8460 §4.3.2.1), the full UTC day of a TLS report (§4.1), and the hour
boundaries of an aggregate report's period (RFC 7489 §7.2); its line numbers refer to `dea6cd90`,
under `libs/Hermod/Hermod/SMTP/`. The fifty-third (S-64, S-65) tests what the server takes of the
DSN extension beyond the syntax of its parameters: the command line of 1036 characters a
conforming MTA must be able to read (RFC 3461 §5.4), and the characters an ENVID or an ORCPT may
stand for once its xtext is decoded (§4.2, §4.4, §5.1); its line numbers refer to `200a4ac3`,
under `libs/Hermod/Hermod/SMTP/`. The fifty-fourth (S-66, S-67) reads the receiver's own
Authentication-Results field with the grammar of RFC 8601 §2.2: an address literal where a pvalue
is a token, a quoted-string or a domain-name, and a d= that is no domain-name written as header.d;
its line numbers refer to `19e1a306`, under `libs/Hermod/Hermod/SMTP/`. The fifty-fifth (A-12,
C-28) tests two ends of an exchange the earlier rounds took for granted: the ARC-Authentication-Results
of a hop that authenticated nothing (RFC 8617 §4.1.1, RFC 8601 §2.2), and the attribute m= that
RFC 5802 §5.1 reserves in a SCRAM server-first-message; its line numbers refer to `a6e289fd`,
under `libs/Hermod/Hermod/SMTP/`. The fifty-sixth (S-68, S-69) reads the mailbox of a path with
the grammar of RFC 5321 §4.1.2, beyond the address literals of S-59: a local part that is a
Dot-string or a Quoted-string, and a domain made of sub-domains; its line numbers refer to
`f8caa66f`, under `libs/Hermod/Hermod/SMTP/`. The fifty-seventh (C-29, O-39) turns the same
question to the two clients: what they put into MAIL and RCPT of an envelope address an
application hands them with control characters in it (RFC 5321 §4.1.2, §2.3.8); its line numbers
refer to `0cb1d9d9`, under `libs/Hermod/Hermod/SMTP/`. The fifty-eighth (C-30) asks what the
submission client does with the reply to the EHLO it sends again inside TLS (RFC 3207 §4.2, RFC
5321 §4.1.1.1); its line numbers refer to `c0345810`, under `libs/Hermod/Hermod/SMTP/`. The
fifty-ninth (S-70) asks what the server puts into the TCP-info of its Received line of the name the
reverse DNS gives the client's address (RFC 5321 §4.4, RFC 2181 §11); its line numbers refer to
`b0f713bb`, under `libs/Hermod/Hermod/`. The sixtieth (K-12 to K-14) asks what a read receipt
takes from the subject of the message, and how it is dated (RFC 5322 §2.2, §3.3, §4, RFC 2047,
RFC 8098 §2.1); its line numbers refer to `1b645306`, under `libs/Hermod/Hermod/SMTP/`. The
sixty-first (E-32, E-33, K-15) asks what `EMail.ToText` writes back of a message `EMail.Parse`
read - its folded fields, its fields of one name, their order - and of the request a read
receipt is addressed to (RFC 5322 §2.1.1, §2.2.3, §3.6, RFC 5321 §4.4, §4.5.3.1.6, RFC 8098 §3);
its line numbers refer to `af1012b0`, under `libs/Hermod/Hermod/SMTP/`. The sixty-second (V-43,
P-7, A-13) asks how the DKIM verifier, the signer and the ARC validator canonicalize a body
"simple" whose last line is a control character (RFC 6376 §3.4.3, RFC 8617 §4.1.2, RFC 5322
§3.5); its line numbers refer to `bbb000ca`, under `libs/Hermod/Hermod/SMTP/`. The sixty-third
(E-34, E-35, K-16) asks what `EMail` reads of the fields of a message, and what a read receipt
takes from it, under the Turkish and the Azerbaijani culture, and when two addresses are one
mailbox (RFC 5234 §2.3, RFC 5322 §3.6.4, §3.6.8, RFC 8098 §2.1, §3.2.5, RFC 5321 §2.4); its line numbers refer to `f235deeb`, under `libs/Hermod/Hermod/SMTP/`.
The sixty-fourth (D-19, E-36, E-37) asks where the close delimiter of a DSN goes after a
returned message whose last line is a control character, when two List-Id fields name one
list, and how the relational operators order two addresses (RFC 2046 §5.1.1, RFC 3461 §6.2,
RFC 2919 §6, RFC 5321 §2.4); its line numbers refer to `b191bcae`, under
`libs/Hermod/Hermod/SMTP/`. The sixty-fifth (Q-5, Q-6) asks how the server reads and writes,
and the clients write, a lowered MT-PRIORITY under a culture whose minus sign is not the ASCII
hyphen-minus (RFC 6710 §4.1, §7, RFC 5321 §4.1.2, RFC 5322 §2.2); its line numbers refer to
`aff1427b`, under `libs/Hermod/Hermod/SMTP/`. The sixty-sixth (C-31, E-38, A-14) asks how the
numbers of three grammars are read - the iteration count of SCRAM, the section numbers of RFC 2231
continuations and the instance of an ARC set - when they carry a sign, a space or a leading zero
(RFC 5802 §7, RFC 4954 §4, RFC 2231 §3, RFC 8617 §3.9, §5.2); its line numbers refer to
`090dfc69`, under `libs/Hermod/Hermod/SMTP/`. The sixty-seventh (E-39, I-8) asks how the digits
of a date and of a next hop's status code are read when they are digits of another script -
Arabic-Indic, Devanagari, fullwidth - which `\d` of .NET matches and `Int32.Parse` refuses
(RFC 5322 §3.3, §4.3, RFC 3463 §2, RFC 3464 §2.1, §2.3.4, RFC 5234 Appendix B.1); its line
numbers refer to `3f5d8fd9`, under `libs/Hermod/Hermod/SMTP/`. The sixty-eighth (E-40, D-20)
asks how two checks of .NET read what they are given: `$`, which a regex matches before a
final line feed too, and `String.StartsWith` with a string, which compares by the culture and
passes over a zero width space or a soft hyphen (RFC 5322 §2.2, §3.6.4, RFC 2045 §7, RFC 3461
§9.2); its line numbers refer to `396eb4ae`, under `libs/Hermod/Hermod/SMTP/`. The
sixty-ninth (Q-7) asks with which priority the reports on a message go out - bounces,
"delayed", "relayed" and "delivered" DSNs - when the message came with MT-PRIORITY (RFC 6710
§4.6); its line numbers refer to `71eff405`, under `libs/Hermod/Hermod/SMTP/`. The seventieth
(Q-8) asks whether the MAIL command with which a message is relayed carries its priority when
that priority is 0 (RFC 6710 §4.1, §4.2, §5); its line numbers refer to `007e5c8d`, under
`libs/Hermod/Hermod/SMTP/`. The seventy-first (E-41) asks whom an answer goes to when the
mailboxes of the message differ in the case of their local-parts alone (RFC 5321 §2.4, RFC 5322
§3.6.3); its line numbers refer to `1e670eda`, under `libs/Hermod/Hermod/SMTP/`. The
seventy-second (E-42) asks what is left of a display name in quotes that holds parentheses
(RFC 5322 §3.2.2, §3.2.4, §3.4); its line numbers refer to `056d0994`, under
`libs/Hermod/Hermod/SMTP/`. The seventy-third (V-44) asks of which sender the "l" and "o"
macros of SPF are when the local-part in quotes holds an "@" (RFC 7208 §4.1, §7.2, RFC 5321
§4.1.2); its line numbers refer to `3b0b23eb`, under `libs/Hermod/Hermod/SMTP/`. The
seventy-fourth (K-17) asks whether the server sends its MDN to each recipient when one of them
has a local-part in quotes that holds an "@" (RFC 8098 §3, RFC 5321 §4.1.2, RFC 5322 §3.6.4);
its line numbers refer to `e61a6b46`, under `libs/Hermod/Hermod/SMTP/`. The seventy-fifth (E-43)
asks how the description of a List-Id reads when its phrase has several words, some of them in
quotes (RFC 2919 §3, RFC 5322 §3.2.5); its line numbers refer to `ea492af4`, under
`libs/Hermod/Hermod/SMTP/`. The seventy-sixth (S-71) asks what SASLprep makes of a password
that mixes right-to-left characters with others (RFC 4013 §2.4, RFC 3454 §6, RFC 5802 §2.2);
its line numbers refer to `b708945f`, under `libs/Hermod/Hermod/SMTP/`. The seventy-seventh
(S-72, S-73) asks what the server makes of the identity a client names: a SCRAM user name sent
unprepared (RFC 5802 §5.1), and a PLAIN message with more NULs than the two that part it (RFC
4616 §2); its line numbers refer to `f459b89a`, under `libs/Hermod/Hermod/SMTP/`. The
seventy-eighth (S-74) asks what the server says first when a client chooses LOGIN, a mechanism
in which the server begins (draft-murchison-sasl-login §2.2, RFC 4954 §4, RFC 4422 §3); its line
numbers refer to `dc7e5a31`, under `libs/Hermod/Hermod/SMTP/`. The seventy-ninth (S-75) asks
what the server answers when a client sends an empty response to the empty challenge of a
mechanism in which the client begins (RFC 4422 §3, RFC 4616 §2, RFC 5802 §7); its line numbers
refer to `61a999b3`, under `libs/Hermod/Hermod/SMTP/`. The eightieth (S-76) asks which command
of a client that has not authenticated the submission port refuses (RFC 6409 §4.3, RFC 4954
§6); its line numbers refer to `5f65b962`, under `libs/Hermod/Hermod/SMTP/`. The eighty-first
(S-77) asks what a response with a bare CR or LF, or with an octet that is no UTF-8, does to the
AUTH exchange (RFC 4954 §4, RFC 5321 §2.3.8); its line numbers refer to `ef5943a7`, under
`libs/Hermod/Hermod/SMTP/`. The eighty-second (S-78) asks what an AUTH parameter of MAIL has to
stand for (RFC 4954 §5, §8); its line numbers refer to `0abee939`, under
`libs/Hermod/Hermod/SMTP/`. The eighty-third (S-79) asks what a server that announces "SIZE 0"
takes (RFC 1870 §3, §4, §6.1); its line numbers refer to `89338c9c`, under
`libs/Hermod/Hermod/SMTP/`. The eighty-fourth (S-80) asks what is delivered when the end of data
is answered with 451 (RFC 5321 §4.2.5, RFC 8098 §2.3); its line numbers refer to `92177b72`,
under `libs/Hermod/Hermod/SMTP/`. The eighty-fifth (S-81) asks what the end of data is answered
with when the relay queue fails (RFC 5321 §3.8, §4.2.5); its line numbers refer to `55de3c9f`,
under `libs/Hermod/Hermod/SMTP/`. The eighty-sixth (S-82) asks what an EHLO argument in brackets
that is no address literal becomes in the Received field (RFC 5321 §4.1.3, §4.4); its line
numbers refer to `7fa16d28`, under `libs/Hermod/Hermod/SMTP/`. The eighty-seventh (S-83) asks
what a domain of MAIL or RCPT in an SMTPUTF8 transaction is that is no U-label (RFC 6531 §3.3,
RFC 5890 §2.3.2.1, RFC 5891 §5.4); its line numbers refer to `b17e0f0f`, under
`libs/Hermod/Hermod/SMTP/`. The eighty-eighth (S-84) asks what a name with a label of more than
63 octets is in EHLO, HELO, MAIL and RCPT (RFC 5321 §2.3.5, RFC 1035 §2.3.1, §2.3.4); its line
numbers refer to `d006c2d6`, under `libs/Hermod/Hermod/SMTP/`. The eighty-ninth (S-85) asks
whether the postmaster in a quoted form - `"postmaster"@hermod.test` - is the postmaster (RFC 5321
§4.1.2, §4.5.1); its line numbers refer to `4ea216f6`, under `libs/Hermod/Hermod/SMTP/`. The
ninetieth (S-86) asks whether a domain literal of the server's own address - `postmaster@[127.0.0.1]`
- is the server's (RFC 1123 §5.2.17, RFC 5321 §4.1.3); its line numbers refer to `d95d1f42`, under
`libs/Hermod/Hermod/SMTP/`. The ninety-first (S-87) asks whether the postmaster at the server's own
name - `postmaster@mx.hermod.test`, the address `RCPT TO:<Postmaster>` is stored for - is the
server's (RFC 5321 §4.5.1); its line numbers refer to `825d9b98`, under `libs/Hermod/Hermod/SMTP/`.
The ninety-second (S-88) asks whether the message the server takes as the Message Submission
Agent goes on with a Date and a Message-ID of RFC 5322 when the client gave it ones that are
not - or two (RFC 6409 §8, §8.2, §8.3); its line numbers refer to `e794a690`, under
`libs/Hermod/Hermod/SMTP/`. The ninety-third (S-89) asks whether the server, as the Message
Submission Agent, sends on a To, Cc, Reply-To or Sender at a single-label domain or of no
RFC 5322 syntax (RFC 6409 §4.2, §5.1); its line numbers refer to `f03b2734`, under
`libs/Hermod/Hermod/SMTP/`. The ninety-fourth (S-90) asks whether a submitted message goes on
with two of a field RFC 5322 has once - From, Sender, Reply-To, To, Cc - or with a From of two
mailboxes and no Sender (RFC 6409 §8, RFC 5322 §3.6, §3.6.2); its line numbers refer to
`10b5443b`, under `libs/Hermod/Hermod/SMTP/`. The ninety-fifth (S-91) asks what becomes of the
fields the server puts on top of a message whose first line begins with white space (RFC 5321
§4.4, RFC 5322 §2.2.3); its line numbers refer to `56ae3096`, under `libs/Hermod/Hermod/SMTP/`.
The ninety-sixth (S-92) asks what the server reads in a message that begins with an empty line,
and so has no header section (RFC 5322 §2.1); its line numbers refer to `e76e53e3`, under
`libs/Hermod/Hermod/SMTP/`. The ninety-seventh (S-93) asks whether every line in the header
section of a submitted message is a header field (RFC 6409 §8, RFC 5322 §2.2); its line numbers
refer to `e54f66fb`, under `libs/Hermod/Hermod/SMTP/`. The ninety-eighth (S-94) asks whether the
postmaster gets mail that fails SPF or DMARC (RFC 5321 §4.5.1); its line numbers refer to
`a009c447`, under `libs/Hermod/Hermod/SMTP/`. The ninety-ninth (C-32, O-40, D-21) asks whether a
message is taken for an internationalized one when its UTF-8 is in the header fields of its body
parts only (RFC 6532 §3.7, RFC 6531 §3.4, §3.5) - in the submission client, in the relay and in a
bounce; its line numbers refer to `57833ade`, under `libs/Hermod/Hermod/SMTP/`. The hundredth
(D-22, D-23) asks whether a report gets back to a server that takes less than the message needed -
one without SMTPUTF8, without 8BITMIME or without BINARYMIME (RFC 6533 §4.5, RFC 6522 §3, RFC 5321
§6.1); its line numbers refer to `48b0e6c2`, under `libs/Hermod/Hermod/SMTP/`. The hundred and
first (D-24, D-25) asks whose words a report has in its Diagnostic-Code - those of the next hop,
which Remote-MTA names, or the relay's own (RFC 3464 §2.3.5, §2.3.6, RFC 3461 §9.2); its line
numbers refer to `d9cbee34`, under `libs/Hermod/Hermod/SMTP/`. The hundred and second (O-41, D-26)
asks what is left of a message when the relay ends between two writes of what follows an attempt -
a crash, or an operator who stops it (RFC 5321 §6.1, RFC 3461 §5.2.2); its line numbers refer to
`6ec2c5d4`, under `libs/Hermod/Hermod/SMTP/`. The hundred and third (O-42, O-43) asks when a recipient
refused for now is tried again, and when it is given up on, if the next hop took the other recipients
of the message or refused them for good (RFC 5321 §4.5.4.1); its line numbers refer to `2b27203f`,
under `libs/Hermod/Hermod/SMTP/`. The hundred and fourth (S-95, C-33, C-34, O-44) asks what the timers
of the two clients are for - a command and its reply, a buffer of the message (RFC 5321 §4.5.3.2) -, and
whether mail for a domain with a long name (§4.5.3.1.2) gets into the queue; its line numbers refer to
`65e2ed06`, under `libs/Hermod/Hermod/SMTP/`. The hundred and fifth (S-96, O-45, O-46, O-47, T-13) asks
what follows a STARTTLS answered with 220 when no TLS handshake does: how long the relay and the server
wait for it (RFC 5321 §4.5.3.2), what becomes of a message that does not need TLS (RFC 8689 §4.2.2), and
what the TLS report says of it (RFC 8460 §4.3); its line numbers refer to `69df81a0`, under
`libs/Hermod/Hermod/SMTP/`. The hundred and sixth (S-97, O-48, O-49, O-50) asks what becomes of the mail
when the relay cannot write to its queue for a while - a full disk, a file somebody has open (RFC 5321
§6.1, §4.5.4.1); its line numbers refer to `5579301e`, under `libs/Hermod/Hermod/SMTP/`. The hundred and
seventh (T-14 to T-18) asks which sessions of the relay a TLS report counts, what it says of the MTA-STS
policy behind them, and what the DKIM signature of the report mail covers (RFC 8460 §3, §4.3.1, §4.4,
§5.3); its line numbers refer to `493e7078`, under `libs/Hermod/Hermod/SMTP/`. The hundred and eighth
(R-21 to R-24) asks what the reported message writes into the report on it - characters XML has no place
for, 8-bit and overlong header lines, a header in another charset (RFC 7489 §7.2.1, §7.3, RFC 6591 §3.1,
RFC 2045 §6.2, RFC 5965 §7.1); its line numbers refer to `efce58c3`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninth (S-98, O-51, D-27, R-25, T-19) asks what a server whose own name is configured in
U-labels writes into the messages it makes or signs - bounces, DMARC and TLS reports, the Message-ID of a
submission, its DKIM signature (RFC 5322 §2.2, RFC 6531 §3.2, RFC 6376 §3.5, RFC 8460 §5.1); its line
numbers refer to `7ea32535`, under `libs/Hermod/Hermod/SMTP/`. The hundred and tenth (R-26 to R-29, T-20,
E-44, E-45) asks where a report, and an answer to a list, goes when the mailto URI that says so names an
internationalized domain (RFC 6068 §2, RFC 8616 §6, RFC 5890 §2.3.2.4), or several mailboxes (RFC 7489
§7.2.1, §7.2.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eleventh (E-46, E-47, E-48) asks what the message builder writes when the text it is given is
unusual: text that looks like an encoded word (RFC 2047 §7), white space where a line is folded (RFC 5322
§3.2.2, §4.2), an address that is no addr-spec (§3.4.1); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and twelfth (E-49, E-50) asks what a comment does to the address list it stands in (RFC 5322
§3.2.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirteenth (E-51, E-52, E-53, E-54) asks what becomes of a message that is not quite right when
it is answered or attached: a Message-ID that is no msg-id (RFC 5322 §3.6.4), a zone of more than 14 hours
(§3.3), 8-bit data (RFC 2045 §6.2, RFC 6532 §3.7); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and fourteenth (K-18, K-19, K-20) asks when a read receipt is made, and when it must not be (RFC
8098 §2.1, §2.2, §3.2.5); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifteenth (K-21, K-22, K-23) asks what `EMail.CreateReadReceipt`, which the server's automatic
receipts are made with, too, writes when the reader or the message is not US-ASCII (RFC 5322 §3.4, RFC 2045
§6.2, RFC 6533 §5); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixteenth (E-55, E-56, E-57, E-58, E-59) asks what `EMail.Parse` and `EMailBodypart`, which the
mail storages read a message with, make of one that is not as it should be, and how a Content-Description is
written (RFC 6854 §2.1, RFC 2046 §5.1, RFC 2045 §8); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and seventeenth (E-60, E-61) asks what `MimeMessage` gives a mail program to show and to save: the
texts of a multipart/mixed, and the file name of an attachment (RFC 2049 §2, RFC 2183 §2.3); its line numbers
refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eighteenth (E-62, E-63, E-64) asks whether an `EMail` that was read is written back as it was,
and what of its blind copies goes with it (RFC 1847 §2.1, RFC 5322 §2.1, §3.6.6); its line numbers refer to
`f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and nineteenth (E-65, E-66, E-67, E-68, E-69, E-70, K-24) asks what the e-mail builder writes when a
field is set by its name, a value is unusual, or something is attached (RFC 5322 §2.1.1, §2.2, §3.6, RFC 2045
§6.2, RFC 2046 §5.2.1, RFC 8098 §3.2.1); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and twentieth (I-9, I-10, I-11) asks which TLS reports are to be believed, and whether they are read
in every form MIME allows (RFC 8460 §3, §4.4, RFC 2045 §1, RFC 2231 §3); its line numbers refer to `f9e65e71`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-first (G-7, G-8, G-9, G-10) asks what an OpenPGP key says of itself, and which packets
may stand around a signature or a ciphertext (RFC 9580 §5.1, §5.2, §5.4, §5.8, §10.4, RFC 3156 §3); its line
numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-second (A-15, A-16, A-17, A-18, A-19, A-20, A-21) asks how an ARC set is read where it
differs from a DKIM signature, and what the sealer signs (RFC 8617 §3.9, §4.1, RFC 8601 §2.2, RFC 6376 §3.2,
§3.5, RFC 8301 §3.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-third (N-11, N-12) asks which of several TLSA records count, and what becomes of one
whose data is malformed (RFC 7671 §9, RFC 7672 §2.2, §5, RFC 6698 §4.1); its line numbers refer to `f9e65e71`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-fourth (G-11, G-12, G-13, G-14, G-15) asks which algorithms and keys OpenPGP still
allows, and what the keys of the recipients ask for (RFC 9580 §5.2.1.8, §5.2.3.7, §9.3, §9.5, §12); its line
numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-fifth (E-71, E-72) asks what `EMail` takes for the Message-ID of a message, and when a
builder names a sender (RFC 5322 §3.6.2, §3.6.4, §4); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-sixth (E-73, E-74) asks what a comment does to a MIME parameter, and in which byte order
UTF-16 is read (RFC 2045 §1, §5.1, RFC 5322 §3.2.2, RFC 2781 §4.3); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-seventh (G-16, G-17) asks in which charset a decrypted text is read, and whether a
recipient who is not named can read it (RFC 3156 §3, RFC 9580 §5.1.8); its line numbers refer to `f9e65e71`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-eighth (M-12) asks which name of a certificate counts under an MTA-STS policy (RFC 8461
§3.3, §4.2, RFC 9525 §2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and twenty-ninth (E-75, E-76) asks what becomes of the text of an address, and of a list of them
(RFC 5322 §3.2.2, §3.2.4, §3.4, §4.4, RFC 2047 §5); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and thirtieth (E-77, E-78) asks the same of the importance of a message and of the parameters of a
signed one (RFC 2156 App. E, RFC 5322 §3.2.2, RFC 1847 §2.1, §2.2); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-first (L-5) asks in which forms an operator may write the addresses of a list (RFC 5952,
RFC 4291 §2.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-second (S-99) asks what is in a mailbox when the storing of a message is broken off (RFC
5321 §6.1); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-third (G-18, G-19, G-20) asks what may be wrong beside an OpenPGP object without harm to
it: the checksum of its armor, and packets that are not understood (RFC 9580 §4.3, §5.2.5, §5.14, §6.1); its
line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-fourth (G-21, G-22) asks the same of the session keys of an encrypted message, and of a
key (RFC 9580 §4.3, §5.2.5, §5.14, §10.3.2.1); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-fifth (T-21, T-22, T-23) asks when a TLS report goes out, and under whose name (RFC 8460
§3, §5.1, §5.3, §5.5); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-sixth (V-45, V-46, V-47, V-48, V-49) reads RFC 9989, which has obsoleted RFC 7489 in May
2026: which record applies to a message, and when two domains are aligned (§3.2.13, §4.7, §4.8, §4.10, §5.3.6);
its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-seventh (V-50, V-51) asks what the server does with a message under p=reject, and what it
writes about the policy (RFC 9989 §5.4, §7.4, §9.1); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-eighth (R-30, R-31, R-32, R-33) reads RFC 9990: the aggregate report has a schema and a
namespace of its own (§3.1, §3.5, Appendix A, RFC 9989 §4.7, §4.8); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and thirty-ninth (R-34, R-35) asks who may receive a DMARC report (RFC 9990 §4, RFC 9991 §2, §5);
its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fortieth (V-52, V-53) looks at the keys DkimKeyGenerator makes: the name of the record, and the
file of the private key (RFC 6376 §3.1, §3.5); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and forty-first (C-35, C-36) sends what was received before, and to a recipient without a domain
(RFC 5321 §2.1, §4.4); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-second (S-100) reads a stored message with the eyes of its other recipients (RFC 5321
§7.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-third (E-79, E-80) reads messages with a field that is there twice (RFC 5322 §3.6, §4.5,
§4.5.3); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-fourth (E-81, E-82) attaches files without naming their type, and puts parts of an unknown
type into another message (RFC 2045 §5.1, RFC 2046 §4.1.1, §4.5.1); its line numbers refer to `f9e65e71`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and forty-fifth (I-12) reads a TLS report whose JSON is written in another way (RFC 8460 §4.4, RFC
7159 §6, §8.1); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-sixth (E-83) builds a message with nothing but what a message needs (RFC 5322 §3.6); its
line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-seventh (E-84) nests: multiparts in multiparts, and compression in compression (RFC 2046
§5.1.2, RFC 5321 §7.8, RFC 9580 §13.14); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-eighth (E-85) measures how the time to read a header field grows with its length (RFC 5322
§3.2.2, §3.3); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and forty-ninth (E-86) reads Appendix A.6.3 of RFC 5322: a line of a folded field that is white
space alone (§2.1, §4, §4.2); its line numbers refer to `f9e65e71`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-third (S-101, S-102, S-103, S-104) keeps whole sessions with the server: RSET before EHLO,
a slow chunk, a name another keyboard writes, the trace field of a submission (RFC 5321 §3.8, §4.1.1.5, RFC 4616
§2, RFC 8314 §4.3); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-fourth (V-54) runs the test suite of OpenSPF against the SPF check (RFC 7208 §5.3, §5.4,
§7.1); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-fifth (V-55, V-57) sends mail whose From names a domain that is no host name, and
publishes policies with a tag twice (RFC 9989 §4.7, §4.10.1, §5.3.1, RFC 5322 §3.4.1); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-sixth (S-105, V-56) reads Authentication-Results: what the server says of several
signatures, and which fields it takes out (RFC 8601 §2.7.1, §5, RFC 6008 §4); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-seventh (V-58) asks which header fields the signature of the relay covers when the
configuration names none (RFC 8058 §4, RFC 6376 §5.4.1); its line numbers refer to `03b1d961`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-eighth (C-37) answers EHLO with a parameter behind SMTPUTF8 (RFC 6531 §3.1); its line
numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and fifty-ninth (O-52, D-28) keeps 400 sessions with a next hop that refuses some recipients, and
then the message (RFC 5321 §4.2.1, §6.1, RFC 3464 §2.3.4, RFC 3463 §3.1); its line numbers refer to `03b1d961`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixtieth (N-13) presents certificates for another purpose under a DANE-TA trust anchor (RFC 6698
§2.1.1, RFC 5280 §4.2.1.12); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-first (E-87, E-88, E-89, E-90) writes 314000 dates, addresses, parameters and message ids
from the grammar, the obsolete one too, and reads them (RFC 5322 §3.2.2, §4.3, §4.4, RFC 2231 §3); its line
numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-second (E-91, E-92) writes 3000 messages and has Python read them (RFC 2046 §5.2.1, RFC
2047 §2); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-third (E-93) reads texts in every charset IANA has a name for, beside Python (RFC 2046
§4.1.2); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-fourth (G-23, G-24, G-25) exchanges signed and encrypted messages with GnuPG, and signs
messages with signatures of every type (RFC 3156 §4, §5, RFC 9580 §5.2.1, §5.2.3.35); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-fifth (I-13) sends reports with counts as large as a number can be (RFC 8460 §4.4, RFC
9990 Appendix A); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-sixth (V-59, V-60, A-22, A-23, E-94) reads what others keep to test their own programs:
the DKIM messages of Mail::DKIM, the ARC test suite, 115 bounces from flufl.bounce, the messages of MIME-tools
(RFC 6376 §3.2, §3.5, §6.1.1, RFC 8617 §4.1.2, §4.1.3, RFC 2047 §4.1); its line numbers refer to `03b1d961`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and sixty-seventh (D-29, S-106) compares what is taken for a U-label with IDNA2008, and reports in
which the original recipient is in UTF-8 (RFC 5891 §5.4, RFC 6531 §3.3, RFC 6533 §3); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and seventy-fifth (S-107) reads the MUST sentences of the core RFCs that no test names, and what a
reply may have in it (RFC 6531 §3.7.4.2); its line numbers refer to `03b1d961`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and seventy-sixth (R-36) looks at the address a DMARC report names as its source (RFC 9990
§3.1.1.8); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eightieth (S-108, S-109, S-110) signs in with accounts of a user file: names and passwords in
other forms of Unicode, and the file changed meanwhile (RFC 4616 §2, RFC 4954 §4, §6); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-first (N-14) puts the trust anchor of DANE-TA into the DNS alone (RFC 7671 §5.2.2,
§5.2.3); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-fourth (E-95) compares message ids (RFC 5322 §3.6.4); its line numbers refer to
`03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-fifth (O-53, O-54) has more messages wait than one look at the queue takes, and MX hosts
with an underscore in their names (RFC 5321 §4.5.4.1, §5.1, RFC 2181 §11); its line numbers refer to `03b1d961`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-sixth (K-25, K-26) follows the original recipient into the header of a message and into
its receipt (RFC 6533 §3, §5, RFC 8098 §3.2.3); its line numbers refer to `03b1d961`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-eighth (O-55, O-56) starts the relay anew while a message waits, and has the first MX
host refuse EHLO (RFC 3461 §5.2.5, RFC 5321 §5.1); its line numbers refer to `03b1d961`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and eighty-ninth (M-13, V-61) asks a name server on the wire, through the DNS client of the stack,
and not a stub of it (RFC 1034 §3.6.2, RFC 2181 §11, RFC 8461 §3.1, §8.2); its line numbers refer to `03b1d961`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-fourth (O-57) has the connection to the next hop lost after the replies to RCPT (RFC 5321
§3.3, §4.2.1); its line numbers refer to `03b1d961`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-fifth (S-111, C-38, O-58) looks beneath TLS at how a connection ends (RFC 8446 §6.1); its
line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-sixth (S-112) puts white space behind the commands (RFC 5321 §4.1.1); its line numbers
refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-seventh (C-41, C-39) signs in with SCRAM: a user name in another form of Unicode, and a
server that asks for a hundred million iterations (RFC 5802 §5.1, §9); its line numbers refer to `6a22bd33`,
under `libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-eighth (C-40) sends a message to 30,000 recipients through a server that answers each
command before it reads the next (RFC 2920 §3.1); its line numbers refer to `6a22bd33`, under
`libs/Hermod/Hermod/SMTP/`.
The hundred and ninety-ninth (O-59) asks what a relayed message says of its size (RFC 1870 §6, RFC 5321
§4.5.3.1.7); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundredth (O-60) writes TLS-Required with white space before its colon (RFC 8689 §5, RFC 5322 §4.5); its
line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and first (V-62, A-24) publishes DKIM keys as RFC 6376 has them, and not only as everybody
writes them (RFC 6376 §3.6.1); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and second (V-63) has a name server take its time over every lookup of an SPF record (RFC 7208
§4.6.4); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and third (T-24, T-25) reads TLS reports a gateway has touched, and keeps them under calendars
that are not Gregorian (RFC 2045 §6.8, RFC 8460); its line numbers refer to `6a22bd33`, under
`libs/Hermod/Hermod/SMTP/`.
The two hundred and fourth (S-113) compares the status codes of messages refused for their authentication with
the register (RFC 7372); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventh (C-44, O-63, C-42) has a server refuse a mechanism it offers, or the whole attempt
for now (RFC 4954 §6); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and eighth (O-61) answers the relay with codes that are none (RFC 5321 §4.2); its line numbers
refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and ninth (C-43, O-62) sends a message to blind copies alone (RFC 5321 Appendix B, RFC 5322
§3.6.3); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and tenth (S-114) mixes left-to-right and right-to-left letters in a label (RFC 5891 §5.4, RFC
5893 §2); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and eleventh (A-25) measures the lines of an ARC set (RFC 5322 §2.1.1); its line numbers refer
to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twelfth (E-96) reads a boundary that looks like an encoded word (RFC 2047 §5, RFC 2046
§5.1.1); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirteenth (C-45, O-64) signs in with a user name that has an accent typed in two characters
(RFC 4954 §4, RFC 4013); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fourteenth (C-46) gives SCRAM extensions that nobody knows (RFC 5802 §5.1, §7); its line
numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifteenth (E-97) measures how the time for a text grows with its length; its line numbers
refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixteenth (O-65) looks at how much of the queue is in memory; its line numbers refer to
`6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventeenth (C-47) goes through every combination of replies to a message for three
recipients, and through commands in any order (RFC 5321 §3.3, §4.1.4, §4.2); its line numbers refer to
`6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and eighteenth (no finding) has CPython read what Hermod writes, and Hermod what CPython writes,
and looks at the server name in the TLS handshake (RFC 6066 §3).
The two hundred and nineteenth (S-115) asks the tables of the stack for every code point: U-labels (RFC 5892),
user names and passwords (RFC 4013), character sets, and reads dates, address lists and MIME trees made at
random; its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twentieth (P-8) holds the addresses the relay does not connect to against the IANA
registries (RFC 6890 §2.2); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-first (T-26) takes the DNS away at the moment a TLS report is due (RFC 8460 §3,
§5.5); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-second (no finding) canonicalizes 60,000 header fields and bodies made at random (RFC
6376 §3.4), and gives every parser long fields of little sense.
The two hundred and twenty-third (no finding) sends with nullmailer, which shares its SMTP client with no other
program tried so far.
The two hundred and twenty-fourth (N-15) has the suite run with code coverage, reads what it never runs, and
takes a smart host that is an alias in a signed zone for a host in one that is not (RFC 7672 §2.2.2); its line
numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-fifth (S-116) asks with SCRAM twice for a name that has no account (RFC 5802 §5); its
line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-sixth (S-117) runs the suite where .NET has no ICU, and in a time zone of 45 minutes
(RFC 4013 §2.2, RFC 5891 §5.4); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-seventh (L-6) has one host come back with the next address of its /64 (RFC 4291
§2.5.1); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-eighth (O-66) has the smart host refuse the relay's own credentials (RFC 5321 §6.1,
RFC 4954 §6); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and twenty-ninth (T-27) offers the submission port one cipher suite at a time (RFC 9325 §4.1,
§4.2); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirtieth (no finding) compares every enhanced status code the stack sends with the registry
(RFC 5248).
The two hundred and thirty-first (no finding) submits with Perl's Net::SMTP, which git send-email uses.
The two hundred and thirty-second (no finding) relays what twelve sessions send at once, to a next hop that
refuses 30 percent of the recipients for now (RFC 5321 §6.1).
The two hundred and thirty-third (no finding) sends commands in no order at all, and holds the replies against a
model of the order (RFC 5321 §4.1.4, RFC 3030 §2).
The two hundred and thirty-fourth (C-48) has the submission client meet a server of TLS 1.2 (RFC 9325 §3.1.1);
its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirty-fifth (C-49) has the submission client look for a server with an IPv6 address alone
(RFC 6540 §2); its line numbers refer to `6a22bd33`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirty-sixth (no finding) puts somebody else in the place of the smart host, and of the
submission server (RFC 4954 §14).
The two hundred and thirty-seventh (S-118) has the application fail where the server asks it (RFC 5321 §4.2);
its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirty-eighth (S-119) has a client read no reply; its line numbers refer to `eec82aa9`,
under `libs/Hermod/Hermod/SMTP/`.
The two hundred and thirty-ninth (S-120) closes a listening socket the server was handed; its line numbers refer
to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fortieth (S-121) submits with REQUIRETLS to an application (RFC 8689 §4.1); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-first (L-7) looks at who may read the files of the server; its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-second (P-9) gives the smart host TLSA records that cannot be used (RFC 7672 §2.2);
its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-third (M-14) does the same under an enforced MTA-STS policy (RFC 8461 §5); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-fourth (O-67) lets 50 messages wait for a destination that is away (RFC 5321
§4.5.4.1); its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-fifth (D-30) asks who hears of the delay then (RFC 3461 §5.2.5); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-sixth (D-31) asks for a report on a message with REQUIRETLS that is stored here (RFC
8689 §5); its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-seventh (O-68) counts what the statistics of the queue count; its line numbers refer
to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-eighth (C-50) sends a message twice through the mailer that only keeps it; its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and forty-ninth (C-51) turns on the trace of the submission client; its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fiftieth (C-52) greets the submission client with a refusal (RFC 5321 §3.1); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-first (C-53) has a message wait for the one before it; its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-second (O-69) gives a domain 60 MX hosts (RFC 5321 §5.1); its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-third (P-10) gives the smart host RSA key transport alone (RFC 9325 §4.1); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-fourth (S-122) asks again which accounts there are (RFC 5802 §7); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-fifth (R-37) lets the DNS and the queue fail when a DMARC report is due (RFC 9990
§3.5, §4); its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-sixth (T-28) lists many addresses for TLS reports (RFC 8460 §3); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-seventh (T-29) lets the queue fail when a TLS report is due (RFC 8460 §5.5); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-eighth (L-8) sends mail to 1,000 names below one domain with MTA-STS (RFC 8461 §3.3);
its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and fifty-ninth (K-27) asks for a receipt for a message with REQUIRETLS (RFC 8689 §6); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixtieth (E-98) gives header fields names that are none (RFC 5322 §2.2); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-first (E-99) gives messages a Message-ID that is none (RFC 5322 §3.6.4); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-second (L-9) puts messages into messages (RFC 2046 §5.2.1); its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-third (I-14) sends a gzipped TLS report in binary (RFC 2045 §6.2); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-fourth (O-70) opens a queue of 150 large messages, and fills one; its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-fifth (O-71) names the relay by another name in the MX records (RFC 5321 §5.1); its
line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-sixth (E-100) puts emojis where they have to be encoded (RFC 2047 §2, RFC 2231 §7);
its line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-seventh (S-123) writes into the log of the server from outside; its line numbers refer
to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-eighth (S-124) looks for credentials in the same log (RFC 5802 §9); its line numbers
refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and sixty-ninth (O-72) does so from the other side, in the log of the relay (RFC 5321 §4.2); its
line numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventieth (O-73) counts what a look at the queue reads; its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-first (no finding) measures how long 21 kinds of costly messages take.
The two hundred and seventy-second (S-125) starts a server again that was stopped (RFC 5321 §4.3.1); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-third (O-74) opens a second queue on the same directory (RFC 5321 §6.1); its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-fourth (O-70 as well) fills a queue instead of opening it.
The two hundred and seventy-fifth (L-10) sends a message of 700,000 header fields; its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-sixth (L-11) gives up a large chunk of BDAT (RFC 3030 §2); its line numbers refer to
`eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-seventh (C-54) counts the octets a message takes on the wire; its line numbers refer
to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.
The two hundred and seventy-eighth (C-55) looks for the text of a message in the trace of the client; its line
numbers refer to `eec82aa9`, under `libs/Hermod/Hermod/SMTP/`.

```powershell
dotnet test SMTPConformanceTests.slnx --filter "TestCategory=KnownIssue"
```

### Open

None. A new finding gets a test tagged `KnownIssue` and a row here.

### Closed

| ID | Severity | Area | Summary | Tests | Fixed in |
|---|---|---|---|---|---|
| [S-1](#s-1) | **critical** | server | SMTP smuggling: bare LF / bare CR end a line, so `<LF>.<LF>` ends DATA | 8 | [Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95) |
| [S-2](#s-2) | **high** | server | A rejected BDAT does not consume its chunk — the chunk is executed as commands | 2 | [Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95) |
| [C-1](#c-1) | **high** | client | STARTTLS refused with 454 → the client continues in cleartext | 1 | [Vanaheimr/Hermod#96](https://github.com/Vanaheimr/Hermod/pull/96) |
| [S-11](#s-11) | medium | server | SMTPUTF8 envelope addresses were decoded as Latin-1 (`jÃ¶ran@…`) | 2 | [Vanaheimr/Hermod#99](https://github.com/Vanaheimr/Hermod/pull/99) |
| [S-14](#s-14) | medium | server | REQUIRETLS and DSN parameters were lost on the way into the relay queue | 2 | [Vanaheimr/Hermod#100](https://github.com/Vanaheimr/Hermod/pull/100) |
| [S-5](#s-5) | medium | server | AUTH failures carried the reply code twice (`535 535 5.7.8 …`) | 2 | [Vanaheimr/Hermod#98](https://github.com/Vanaheimr/Hermod/pull/98) |
| [S-6](#s-6) | medium | server | Unknown or malformed MAIL/RCPT parameters were silently accepted | 6 | [Vanaheimr/Hermod#101](https://github.com/Vanaheimr/Hermod/pull/101) |
| [C-4](#c-4) | medium | client | 8-bit content was sent to a server without 8BITMIME | 2 | [Vanaheimr/Hermod#103](https://github.com/Vanaheimr/Hermod/pull/103) |
| [C-2](#c-2) | medium | client | No fallback to HELO when EHLO was refused | 2 | [Vanaheimr/Hermod#102](https://github.com/Vanaheimr/Hermod/pull/102) |
| [S-3](#s-3) | low | server | DATA after BDAT in the same transaction was accepted | 1 | [Vanaheimr/Hermod#111](https://github.com/Vanaheimr/Hermod/pull/111) |
| [S-7](#s-7) | low | server | `SIZE=` above the limit was not refused at MAIL | 1 | [Vanaheimr/Hermod#109](https://github.com/Vanaheimr/Hermod/pull/109) |
| [S-16](#s-16) | low | server | Undecodable base64 in AUTH was 535, not 501 5.5.2 | 1 | [Vanaheimr/Hermod#110](https://github.com/Vanaheimr/Hermod/pull/110) |
| [S-17](#s-17) | low | server | RSET discarded the authentication | 1 | [Vanaheimr/Hermod#105](https://github.com/Vanaheimr/Hermod/pull/105) |
| [S-4](#s-4) | low | server | Replies without RFC 2034 enhanced status codes | 5 | [Vanaheimr/Hermod#113](https://github.com/Vanaheimr/Hermod/pull/113) |
| [S-8](#s-8) | low | server | HELO/EHLO without argument, DATA/STARTTLS with one: accepted | 4 | [Vanaheimr/Hermod#114](https://github.com/Vanaheimr/Hermod/pull/114) |
| [S-9](#s-9) | low | server | A second MAIL inside a transaction silently restarted it | 1 | [Vanaheimr/Hermod#115](https://github.com/Vanaheimr/Hermod/pull/115) |
| [S-10](#s-10) | low | server | `RCPT TO:<Postmaster>` was refused as a relay attempt | 1 | [Vanaheimr/Hermod#116](https://github.com/Vanaheimr/Hermod/pull/116) |
| [S-15](#s-15) | low | server | AUTH was accepted during a mail transaction | 1 | [Vanaheimr/Hermod#117](https://github.com/Vanaheimr/Hermod/pull/117) |
| [C-5](#c-5) | low | client | A bare LF in the body went out as a bare LF | 1 | [Vanaheimr/Hermod#120](https://github.com/Vanaheimr/Hermod/pull/120) |
| [C-3](#c-3) | low | client | EHLO keywords were matched case-sensitively | 1 | [Vanaheimr/Hermod#118](https://github.com/Vanaheimr/Hermod/pull/118) |
| [C-6](#c-6) | low | client | Default EHLO argument was the bare host name, not an FQDN | 1 | [Vanaheimr/Hermod#119](https://github.com/Vanaheimr/Hermod/pull/119) |
| [C-7](#c-7) | low | client | Declared `SIZE=` was two octets short | 1 | [Vanaheimr/Hermod#120](https://github.com/Vanaheimr/Hermod/pull/120) |
| [S-12](#s-12) | low | server | Non-ASCII addresses were accepted without the SMTPUTF8 parameter | 2 | [Vanaheimr/Hermod#122](https://github.com/Vanaheimr/Hermod/pull/122) |
| [S-13](#s-13) | low | server | With `RequireStartTls`, only MAIL was gated; AUTH, VRFY, RSET were not | 3 | [Vanaheimr/Hermod#123](https://github.com/Vanaheimr/Hermod/pull/123) |
| [C-8](#c-8) | medium | client | A failed attempt ended without QUIT, the connection left open | 7 | [Vanaheimr/Hermod#126](https://github.com/Vanaheimr/Hermod/pull/126) |
| [C-9](#c-9) | low | client | Each TCP read was decoded as UTF-8 on its own; surplus bytes were dropped | 1 | [Vanaheimr/Hermod#127](https://github.com/Vanaheimr/Hermod/pull/127) |
| [S-18](#s-18) | low | server | Listened on IPv4 `Any` only, no address choice, bound ports unknown | 2 | [Vanaheimr/Hermod#125](https://github.com/Vanaheimr/Hermod/pull/125) |
| [S-19](#s-19) | low | server | An idle session was closed without saying why (no 421) | 1 | [Vanaheimr/Hermod#124](https://github.com/Vanaheimr/Hermod/pull/124) |
| [S-20](#s-20) | medium | SCRAM | The server-final-message (v=) travelled in the 235 reply, which SMTP has no room for, not as a 334 challenge | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-27](#s-27) | medium | EXTERNAL | The TLS handshake never asked for a client certificate: SASL EXTERNAL was never offered and never worked | 1 | [Vanaheimr/Hermod#285](https://github.com/Vanaheimr/Hermod/pull/285) |
| [S-28](#s-28) | medium | trace | No loop detection: a message with 150 Received fields was delivered, and relayed on | 2 | [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287) |
| [S-29](#s-29) | medium | trace | No Return-Path at final delivery; one the client wrote into the message was the only one the mailbox saw | 4 | [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287) |
| [S-30](#s-30) | medium | trace | The EHLO argument went into Received unchecked: a client wrote the TCP-info it liked in front of the true one | 3 | [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287) |
| [S-35](#s-35) | medium | IDN | A local domain in the other form - U-labels for A-labels, or the reverse - was a relay request, refused | 2 | [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294) |
| [S-40](#s-40) | medium | AUTH | A user store that could not be asked was 535, "credentials invalid", not 454: every client was told its password is wrong | 2 | [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297) |
| [S-43](#s-43) | medium | trace | An Authentication-Results field the message brought along, with this server's authserv-id, was kept: a sender wrote "dmarc=pass" for the reader's filters | 3 | [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308) |
| [S-21](#s-21) | low | SCRAM | The channel binding flag "y" was refused, though Hermod offers no -PLUS | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-22](#s-22) | low | SCRAM | The c= attribute was not compared with the GS2 header | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-23](#s-23) | low | SCRAM | A requested authorization identity (a=) was ignored: alice asking to act as bob was alice | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-24](#s-24) | low | SCRAM | "=2C" and "=3D" in the user name were not decoded, and a bare "=" was not refused | 3 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-25](#s-25) | low | SCRAM | A mandatory extension (m=) did not fail the authentication | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-26](#s-26) | low | SCRAM | Passwords were not normalized (SASLprep) before they were hashed | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [S-31](#s-31) | low | paths | A source route was taken as part of the mailbox: a local recipient behind one was a relay request | 4 | [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288) |
| [S-32](#s-32) | low | paths | A quoted local part with "@" or ">" in it was cut at the wrong place | 4 | [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288) |
| [S-33](#s-33) | low | commands | HELP and EXPN were unknown commands (500), VRFY without an argument was 252 | 3 | [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288) |
| [S-34](#s-34) | low | SMTPUTF8 | An ORCPT of the UTF-8 address type, in UTF-8, was refused | 1 | [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290) |
| [S-36](#s-36) | low | IDN | A server named in U-labels wrote them into its greeting and its reply to EHLO | 1 | [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294) |
| [S-37](#s-37) | low | AUTH | The longest PLAIN response - 255 octets of authzid, authcid and passwd each - was "500 Line too long" | 2 | [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297) |
| [S-38](#s-38) | low | AUTH | Spaces and tabs in a SASL response were ignored, not refused: what is no base64 signed in | 4 | [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297) |
| [S-39](#s-39) | low | AUTH | A line too long in an AUTH exchange left the exchange open: the next command was taken for a SASL response | 1 | [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297) |
| [S-41](#s-41) | low | server | A server that was stopped closed every session without a word: no 421 | 4 | [Vanaheimr/Hermod#302](https://github.com/Vanaheimr/Hermod/pull/302) |
| [S-42](#s-42) | low | server | RET, ENVID, SIZE, NOTIFY and ORCPT given twice with the same value were taken, not 501 | 5 | [Vanaheimr/Hermod#302](https://github.com/Vanaheimr/Hermod/pull/302) |
| [S-44](#s-44) | low | trace | An Authentication-Results field of a version not supported was kept | 1 | [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308) |
| [S-45](#s-45) | low | trace | The SPF result named the local-part of the reverse-path, which SPF did not authenticate | 1 | [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308) |
| [S-46](#s-46) | low | SMTPUTF8 | An SMTPUTF8 transaction was received "with ESMTP", not "with UTF8SMTP" | 1 | [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308) |
| [S-47](#s-47) | low | SMTPUTF8 | A server named in U-labels wrote A-labels into the Received field of an SMTPUTF8 transaction | 1 | [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308) |
| [S-48](#s-48) | medium | storage | The default store wrote the SPF record of the sender's domain into the stored header as DNS gave it: a line break in it made a header field of its own - "X-DMARC-Result: Pass" - an empty line ended the header | 4 | [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312) |
| [S-49](#s-49) | low | storage | The default store wrote fields of its own before the Return-Path: a stored message did not begin with it | 2 | [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312) |
| [S-50](#s-50) | low | storage | A message whose Message-ID was too long for a file name could not be stored: 451 at every try | 2 | [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312) |
| [S-51](#s-51) | low | trace fields | An EHLO name or a path longer than RFC 5321 allows was taken, and written into a header line of more than 998 characters | 4 | [Vanaheimr/Hermod#335](https://github.com/Vanaheimr/Hermod/pull/335) |
| [S-52](#s-52) | low | replies | EHLO and HELO repeated an argument longer than a domain name in a reply line of more than 512 octets | 2 | [Vanaheimr/Hermod#335](https://github.com/Vanaheimr/Hermod/pull/335) |
| [S-53](#s-53) | low | BDAT | A BDAT with an argument outside the grammar was taken: an end-marker other than LAST, an argument after it, a size with a sign | 3 | [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) |
| [S-54](#s-54) | medium | BDAT | A BDAT whose size could not be read was answered with 501, and its chunk read as commands | 3 | [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) |
| [S-55](#s-55) | low | BDAT | A RCPT after the first chunk of a message was taken, and the message went to its recipient too | 1 | [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) |
| [S-56](#s-56) | medium | submission | A submitted message without Date or From, or with a From that names no domain, was relayed and delivered as it was | 4 | [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) |
| [S-57](#s-57) | low | submission | A submitted message without a Message-ID went on without one | 1 | [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) |
| [S-58](#s-58) | low | submission | A single-label domain in the envelope of a submission was taken, and the message queued for it | 2 | [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) |
| [S-59](#s-59) | low | server | A path with no address literal - [300.1.1.1], [1.2.3], [], [IPv6:zz::1], an unclosed bracket - was taken in MAIL and RCPT | 7 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [S-60](#s-60) | low | server | An A record of a DNS blocklist outside 127.0.0.0/8, or in 127.255.255.0/24, did not list the client | 2 | [Vanaheimr/Hermod#382](https://github.com/Vanaheimr/Hermod/pull/382) |
| [S-61](#s-61) | medium | server | A DNS blocklist that named 127.0.0.1 - one that answers every name with 127.0.0.2 - was used: every client was refused | 1 | [Vanaheimr/Hermod#382](https://github.com/Vanaheimr/Hermod/pull/382) |
| [S-62](#s-62) | low | server | The reply to HELO did not name the server: "250 Hello client.example, pleased to meet you" | 1 | [Vanaheimr/Hermod#383](https://github.com/Vanaheimr/Hermod/pull/383) |
| [S-63](#s-63) | low | server | A command line that is too long was answered with 5.5.6, the code of an authentication exchange line that is too long | 1 | [Vanaheimr/Hermod#383](https://github.com/Vanaheimr/Hermod/pull/383) |
| [S-64](#s-64) | low | server | A command line of 1023 to 1036 characters was refused with 500 Line too long, where RFC 3461 asks for 1036 | 1 | [Vanaheimr/Hermod#430](https://github.com/Vanaheimr/Hermod/pull/430) |
| [S-65](#s-65) | low | server | An ENVID or ORCPT that stood for CR LF, a NUL or octets beyond US-ASCII was taken - only the xtext was checked, not what it stands for | 5 | [Vanaheimr/Hermod#430](https://github.com/Vanaheimr/Hermod/pull/430) |
| [S-66](#s-66) | low | server | An address literal of the reverse-path or of From: was written into Authentication-Results as a bare pvalue: smtp.mailfrom=[127.0.0.1] | 2 | [Vanaheimr/Hermod#437](https://github.com/Vanaheimr/Hermod/pull/437) |
| [S-67](#s-67) | medium | server | The d= of a DKIM signature that did not verify was written as header.d as it was: a d= with a space in it wrote a second dkim=pass of the signer's choosing into Authentication-Results | 3 | [Vanaheimr/Hermod#437](https://github.com/Vanaheimr/Hermod/pull/437) |
| [S-68](#s-68) | low | server | A local part that is no Dot-string - `a..b`, `.alice`, `alice.`, `john doe`, `a,b` - was taken in MAIL and RCPT | 6 | [Vanaheimr/Hermod#444](https://github.com/Vanaheimr/Hermod/pull/444) |
| [S-69](#s-69) | low | server | A domain that is no Domain - `elsewhere..example`, `-elsewhere.example`, `else_where.example`, nothing after the "@", no "@" at all - was taken in MAIL and RCPT | 7 | [Vanaheimr/Hermod#444](https://github.com/Vanaheimr/Hermod/pull/444) |
| [S-70](#s-70) | **high** | server | The name the reverse DNS gave the client's address went into the Received line as it was: a PTR record with CR LF in a label made a header field of its own in every message from that address; a space, a parenthesis, an underscore broke the TCP-info | 5 | [Vanaheimr/Hermod#458](https://github.com/Vanaheimr/Hermod/pull/458) |
| [S-71](#s-71) | low | server | SASLprep took an LCat character for a letter: a Hebrew or Arabic password with a Devanagari or Thai digit passed the bidirectional check, one with a MODIFIER LETTER PRIME failed it - and with SCRAM was then hashed unprepared | 6 | [Vanaheimr/Hermod#498](https://github.com/Vanaheimr/Hermod/pull/498) |
| [S-72](#s-72) | low | server | The SCRAM user name was looked up as the client sent it, not prepared with SASLprep: a client that sent `ju` and a combining diaeresis `rgen`, or RFC 4013's `I` SOFT HYPHEN `X`, was refused for the account `jürgen` or `IX` with the right password | 3 | [Vanaheimr/Hermod#500](https://github.com/Vanaheimr/Hermod/pull/500) |
| [S-73](#s-73) | low | server | A PLAIN message with a third NUL signed in: the password was what came before it, and whatever followed was dropped | 3 | [Vanaheimr/Hermod#500](https://github.com/Vanaheimr/Hermod/pull/500) |
| [S-74](#s-74) | low | server | AUTH LOGIN was answered with an empty challenge, `334 `, where the mechanism has the server ask for the user name: "User Name", or the "Username:" some clients wait for | 1 | [Vanaheimr/Hermod#501](https://github.com/Vanaheimr/Hermod/pull/501) |
| [S-75](#s-75) | low | server | An empty response to the empty challenge of PLAIN or SCRAM-SHA-256 was answered with another empty challenge, as often as it came - and the client's next command was read as a response | 2 | [Vanaheimr/Hermod#502](https://github.com/Vanaheimr/Hermod/pull/502) |
| [S-76](#s-76) | low | server | The submission port took the MAIL of a client that had not authenticated, and its RCPTs, and refused only DATA - where RFC 6409 §4.3 has the MSA refuse MAIL with 530 | 1 | [Vanaheimr/Hermod#503](https://github.com/Vanaheimr/Hermod/pull/503) |
| [S-77](#s-77) | low | server | A response in the AUTH exchange with a bare CR or LF, or with an octet that is no UTF-8, got 500 - and the exchange went on, with the client's next command read as its response; RFC 4954 §4 has a response that cannot be decoded refused with 501, which ends the AUTH command | 3 | [Vanaheimr/Hermod#504](https://github.com/Vanaheimr/Hermod/pull/504) |
| [S-78](#s-78) | low | server | An AUTH parameter of MAIL that stood for no mailbox - `nobody`, `alice@`, CR LF in a local part - was taken with 250 and dropped: only the xtext was checked, where RFC 4954 §8 has its decoded form be a mailbox or "<>" | 4 | [Vanaheimr/Hermod#505](https://github.com/Vanaheimr/Hermod/pull/505) |
| [S-79](#s-79) | low | server | A MaxMessageSize of 0 was announced as "SIZE 0" - which RFC 1870 §3 has say that no fixed maximum is in force - and every message was refused with 552: a declared size at MAIL, a message by DATA, one by BDAT | 4 | [Vanaheimr/Hermod#506](https://github.com/Vanaheimr/Hermod/pull/506) |
| [S-80](#s-80) | medium | server | A store that failed for the second copy of a message - recipients with ORCPTs of their own get one each - was answered with 451, and the first copy stayed delivered: the client, told the message was not taken, sends it again, and the first recipient gets it twice | 2 | [Vanaheimr/Hermod#507](https://github.com/Vanaheimr/Hermod/pull/507) |
| [S-81](#s-81) | medium | server | A relay queue that failed at the end of data closed the connection without a reply, where RFC 5321 §3.8 lets a server close it only after QUIT, a 421 or a timeout; and what was stored or queued before it stayed so - the client, which takes the closed connection for a 451, sends the message again, and those recipients get it twice | 4 | [Vanaheimr/Hermod#508](https://github.com/Vanaheimr/Hermod/pull/508) |
| [S-82](#s-82) | low | server | An EHLO argument in brackets that is no address literal - `[999.1.1.1]`, `[1.2.3]`, `[foo]`, `[IPv6:1::2::3]` - was taken, and written into the Received field as its From-domain, where RFC 5321 §4.4 has a Domain or an address-literal of §4.1.3 | 11 | [Vanaheimr/Hermod#509](https://github.com/Vanaheimr/Hermod/pull/509) |
| [S-83](#s-83) | medium | IDN | A domain of MAIL or RCPT that is no U-label - fullwidth letters, an IDEOGRAPHIC FULL STOP for the dot, a SOFT HYPHEN, a capital, not in NFC - was taken for the domain a mapping makes of it: `alice@ｈｅｒｍｏｄ.test` and `alice@hermod。test` were delivered to alice of hermod.test | 13 | [Vanaheimr/Hermod#510](https://github.com/Vanaheimr/Hermod/pull/510) |
| [S-84](#s-84) | low | paths | A name with a label of more than 63 octets - which no DNS can have - was taken in EHLO, HELO, MAIL and RCPT: a message relayed to `bob@d{64}.example` was queued, and its delivery was "451 4.4.3 The MX lookup of d{64}.example failed; the message is queued" | 12 | [Vanaheimr/Hermod#512](https://github.com/Vanaheimr/Hermod/pull/512) |
| [S-85](#s-85) | low | paths | The postmaster in a quoted form - `"postmaster"@hermod.test`, `"post\master"@hermod.test` - was no postmaster: refused with 550 5.1.1 by a server whose directory knows no such mailbox, and with 554 to a client a DNS blocklist names, where RFC 5321 §4.1.2 has "all quoted forms MUST be treated as equivalent" | 8 | [Vanaheimr/Hermod#516](https://github.com/Vanaheimr/Hermod/pull/516) |
| [S-86](#s-86) | low | server | A domain literal of the server's own address - `postmaster@[127.0.0.1]` to a server the client reached at 127.0.0.1 - was not the server's: refused with 550 5.7.1 to a client not signed in, and queued to be relayed, to the server itself, by a server that relays; RFC 1123 §5.2.17 has "An SMTP MUST accept and recognize a domain literal for any of its own IP addresses" | 6 | [Vanaheimr/Hermod#520](https://github.com/Vanaheimr/Hermod/pull/520) |
| [S-87](#s-87) | low | server | The postmaster at the server's own name - `postmaster@mx.hermod.test`, the address the server stores `RCPT TO:<Postmaster>` for - was not the server's: refused with 550 5.7.1 to a client not signed in, and queued to be relayed, to the server itself, by a server that relays; RFC 5321 §4.5.1 has postmaster "a case-insensitive local name" of every server that relays or delivers | 5 | [Vanaheimr/Hermod#523](https://github.com/Vanaheimr/Hermod/pull/523) |
| [S-88](#s-88) | low | server | A submitted message whose Date or Message-ID was no RFC 5322 syntax - `Date: 2026-11-26T10:00:00Z`, `Message-ID: 0f3c2a@client.example`, an empty one - or which had two of either, was relayed and delivered as it was: only a missing Date or Message-ID was added, where RFC 6409 §8 has "Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]" and §8.3 has the MSA replace a Message-ID that "is not valid syntax" | 11 | [Vanaheimr/Hermod#530](https://github.com/Vanaheimr/Hermod/pull/530) |
| [S-89](#s-89) | low | server | A submitted message with a To, Cc, Reply-To or Sender at a single-label domain - `To: <bob@intranet>` - or of no RFC 5322 syntax - `To: bob@`, `To: <bob@remote.example`, `Reply-To: alice at hermod.test` - was relayed as it was: only the From was checked, where RFC 6409 §4.2 has the MSA that "examines or alters the message text" "ensure that all domains in address header fields are fully qualified" and §5.1 has it "reject messages with illegal address syntax in address header fields" | 15 | [Vanaheimr/Hermod#531](https://github.com/Vanaheimr/Hermod/pull/531) |
| [S-90](#s-90) | low | server | A submitted message with two From, Sender, Reply-To, To or Cc fields, or with a From of two mailboxes and no Sender, was relayed as it was, where RFC 5322 §3.6 has each of these fields at most once, §3.6.2 has the Sender "MUST appear in the message" with a From of more than one mailbox, and RFC 6409 §8 has "Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]" | 9 | [Vanaheimr/Hermod#533](https://github.com/Vanaheimr/Hermod/pull/533) |
| [S-91](#s-91) | medium | server | A message whose first line begins with white space continued the last field the server put on top of it: its sender wrote on in the server's own Received line - a clause, a second date -, behind the "true" of X-DMARC-Quarantine, and behind the Message-ID given to a submission, where RFC 5321 §4.4 has the Received line "MUST be structured as follows", its date-time the last of it | 6 | [Vanaheimr/Hermod#534](https://github.com/Vanaheimr/Hermod/pull/534) |
| [S-92](#s-92) | medium | server | The body of a message that begins with an empty line was read as its header section: a signed message of somebody else, an empty line put in front, was dkim=pass and dmarc=pass with a header.from, and a submission without a From was relayed, where RFC 5322 §2.1 has the body "separated from the header section by an empty line", and what follows the first one is body | 6 | [Vanaheimr/Hermod#535](https://github.com/Vanaheimr/Hermod/pull/535) |
| [S-93](#s-93) | low | server | A submitted message with a line in its header section that is no header field - no colon, `X Tag: a`, `X-Übung: b`, `: d`, the "From " line of an mbox file - was relayed with it, where RFC 5322 §2.2 has a field name of printable US-ASCII characters and a colon after it; a reader that takes such a line for the end of the header finds no From below it | 9 | [Vanaheimr/Hermod#538](https://github.com/Vanaheimr/Hermod/pull/538) |
| [S-94](#s-94) | low | server | Mail to the postmaster that fails SPF with "-all", or DMARC with p=reject, was refused with 550, where RFC 5321 §4.5.1 expects "every reasonable effort to accept mail directed to Postmaster from any other system on the Internet"; a client a DNS blocklist names is let through to the postmaster | 8 | [Vanaheimr/Hermod#540](https://github.com/Vanaheimr/Hermod/pull/540) |
| [S-95](#s-95) | low | relay queue | A message for a domain with a name of 180 octets or more could not be queued: 451 at every try | 4 | [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) |
| [S-96](#s-96) | low | server | A client that asked for TLS and did not go on with the handshake was waited for without end: the session timeout did not hold | 5 | [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) |
| [S-97](#s-97) | medium | relay queue | On Windows, an entry of the queue could not be changed while somebody read it: what became of the message was not noted | 3 | [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) |
| [S-98](#s-98) | low | submission | The Message-ID a server named in U-labels adds to a submission has a "?" for each letter that is not ASCII | 2 | [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) |
| [S-99](#s-99) | **high** | server | A message is written where it is read: one that is broken off stays in the mailbox as an empty or a cut one | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [S-100](#s-100) | medium | server | The stored message names its blind recipients to everybody it is for | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [S-101](#s-101) | low | trace | The Received field of a submission over TLS does not name the cipher suite | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-102](#s-102) | medium | BDAT | A chunk of BDAT that takes longer than the timeout is cut off while it arrives | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-103](#s-103) | low | AUTH | PLAIN and LOGIN look for the user name as it was typed, SCRAM for the prepared one | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-104](#s-104) | low | server | RSET before EHLO lets MAIL be accepted without EHLO | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-105](#s-105) | medium | trace | A forged Authentication-Results field of this server stays when it is not well-formed | 4 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-106](#s-106) | low | IDN | A domain with a symbol or punctuation in it is taken for an internationalized one | 5 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-107](#s-107) | low | SMTPUTF8 | Replies have UTF-8 in them | 5 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-108](#s-108) | low | AUTH | Names and passwords of a user file are compared as they are written there | 4 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-109](#s-109) | medium | AUTH | While the user file is read again, its accounts are refused | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-110](#s-110) | low | AUTH | The authorization identity is compared without preparing it | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [S-111](#s-111) | low | TLS | The server closes a TLS connection without close_notify | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-112](#s-112) | low | commands | White space behind a command that takes no argument is an argument | 7 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-113](#s-113) | low | status codes | Where several authentication checks fail, only SPF is named | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-114](#s-114) | low | IDN | A label that mixes the directions of writing is taken for a U-label | 4 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-115](#s-115) | low | IDN | 59 code points no U-label may have are taken in a domain | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-116](#s-116) | low | AUTH | SCRAM tells which names have an account: the salt of the others changes | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-117](#s-117) | low | SASL, IDN | Without ICU a password is not normalized, and the wrong domains are U-labels | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [S-118](#s-118) | medium | session | An application callback that throws ends the session without a reply | 3 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-119](#s-119) | medium | timeouts | A client that never reads its replies keeps its session for good, and the server from stopping | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-120](#s-120) | low | listener | A socket that accepts nothing any more keeps a processor and the log busy | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-121](#s-121) | medium | REQUIRETLS | REQUIRETLS is taken for an application that does not hear of it | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-122](#s-122) | low | AUTH | An unknown account is told from a known one by the iteration count and by the time | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-123](#s-123) | medium | log | A client without an account writes lines of its own into the log | 4 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-124](#s-124) | low | log | The exchange of SCRAM is in the log | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [S-125](#s-125) | low | listener | A server that is started again binds its ports and serves nobody | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-10](#c-10) | low | client | PIPELINING and CHUNKING were never used | 2 | [Vanaheimr/Hermod#127](https://github.com/Vanaheimr/Hermod/pull/127) |
| [O-1](#o-1) | **high** | outbound | Every reply but EHLO's was read as one line: a multi-line reply shifted all that followed | 5 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-2](#o-2) | **high** | outbound | A recipient the next hop refused disappeared: no bounce, no retry | 2 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-3](#o-3) | medium | outbound | No SMTPUTF8, no BODY=8BITMIME, no check that the next hop could take the message | 6 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-4](#o-4) | medium | outbound | REQUIRETLS was not passed on to the next hop | 2 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-5](#o-5) | medium | outbound | `ReadTimeoutMs` had no effect: a silent server held the delivery forever | 1 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-6](#o-6) | low | outbound | A failed delivery ended without QUIT | 3 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-7](#o-7) | low | outbound | EHLO keywords matched as substrings: "DSN" in the server's name was a DSN extension | 1 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-8](#o-8) | low | outbound | HELO after any EHLO refusal, a 421 included | 1 | [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) |
| [O-9](#o-9) | medium | outbound routing | A temporary error of the MX lookup sent the message to the domain's own address | 2 | [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280) |
| [O-10](#o-10) | low | outbound routing | A domain that did not exist, or whose MX hosts did not, was retried instead of reported | 2 | [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280) |
| [O-11](#o-11) | low | outbound routing | MX hosts of the same preference were always tried in the order of the answer | 1 | [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280) |
| [O-12](#o-12) | low | outbound routing | The relay sent to itself, and to MX hosts behind itself, when it was an MX host of the domain | 3 | [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280) |
| [O-13](#o-13) | medium | outbound | The relay waited 60 seconds for the reply to the end of data, not 10 minutes: a slow next hop got the message again | 1 | [Vanaheimr/Hermod#289](https://github.com/Vanaheimr/Hermod/pull/289) |
| [O-14](#o-14) | medium | outbound | The ORCPT the relay wrote was no xtext: a recipient with a "+" was refused by a next hop that checks it - Postfix | 4 | [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290) |
| [O-15](#o-15) | **high** | outbound | A reply code was read by its exact value: a 2yz to MAIL other than 250 was taken for the delivery, and the message reported delivered unsent | 2 | [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293) |
| [O-16](#o-16) | low | outbound | 552 to RCPT, "too many recipients", bounced the recipient instead of trying it again | 2 | [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293) |
| [O-17](#o-17) | medium | outbound routing | A recipient domain in U-labels was never delivered to: its MX lookup failed, and was retried for days | 2 | [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294) |
| [O-18](#o-18) | low | outbound | A relay named in U-labels said EHLO with them | 1 | [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294) |
| [O-19](#o-19) | medium | outbound | The relay signed in to its smart host and left AUTH=<> out of MAIL FROM: the smart host took every message, forwarded ones too, for one its account submitted | 2 | [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298) |
| [O-20](#o-20) | low | outbound | AUTH PLAIN went with its initial response, however long: an AUTH line of more than 512 octets | 1 | [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298) |
| [O-21](#o-21) | medium | outbound | A 554 or 521 greeting of the first MX host bounced the message: the other MX hosts of the domain were never tried | 2 | [Vanaheimr/Hermod#301](https://github.com/Vanaheimr/Hermod/pull/301) |
| [O-22](#o-22) | medium | outbound | A refused session at one address of a multihomed next hop ended the attempt: its other addresses were never tried | 2 | [Vanaheimr/Hermod#301](https://github.com/Vanaheimr/Hermod/pull/301) |
| [O-23](#o-23) | medium | REQUIRETLS | A REQUIRETLS message went to an MX host that neither DNSSEC nor an MTA-STS policy vouched for | 1 | [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304) |
| [O-24](#o-24) | medium | REQUIRETLS | An MX host without REQUIRETLS bounced the message: the other MX hosts of the domain were never tried | 1 | [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304) |
| [O-25](#o-25) | low | REQUIRETLS | No TLS for a REQUIRETLS message - no STARTTLS, a certificate not trusted - was a failure for now, not 5.7.10 | 2 | [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304) |
| [O-26](#o-26) | low | REQUIRETLS | A bounce that carried REQUIRETLS was refused to a next hop without it, 5.7.30, and lost | 1 | [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304) |
| [O-27](#o-27) | low | REQUIRETLS | "TLS-Required: No" was not heeded: an MTA-STS policy held back a report on the domain's broken TLS | 2 | [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304) |
| [O-28](#o-28) | medium | outbound | A next hop that refused the session for now was tried again at once for the next message to it | 2 | [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) |
| [O-29](#o-29) | low | outbound | The retry intervals and the give-up time could not be configured | 2 | [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) |
| [O-30](#o-30) | low | outbound | A message refused for now could be tried again after 27 minutes | 1 | [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) |
| [O-31](#o-31) | low | outbound | Recipients at one domain written two ways - in other capitals, in U-labels and A-labels - got a copy each | 2 | [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) |
| [O-32](#o-32) | medium | outbound | The relay sent binary data to a next hop without BINARYMIME | 4 | [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) |
| [O-33](#o-33) | low | outbound | The relay sent binary data as DATA to a next hop that offers BINARYMIME | 1 | [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) |
| [O-34](#o-34) | low | outbound | What is no address literal was delivered to as the platform reads an address: [127.1], [2130706433] and [0x7f.0.0.1] to 127.0.0.1, [IPv6:127.0.0.1] over IPv4, [::1] without "IPv6:" | 5 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [O-35](#o-35) | low | outbound | The host of an address literal was sent the literal as its name in SNI: "[127.0.0.1]", "[ipv6:::1]" | 2 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [O-36](#o-36) | medium | outbound | The certificate of the host of an address literal was checked against the text of the literal: no certificate for its address matched, and a client that wants valid certificates delivered to no address literal | 2 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [O-37](#o-37) | low | outbound | A queued message the queue stored here kept the Return-Path it came with: two, the envelope's and its own | 1 | [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) |
| [O-38](#o-38) | medium | outbound | A delivery that failed with an error - a mail store that cannot take the message - was never given up on: deferred past the give-up time, the sender never told | 1 | [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) |
| [O-39](#o-39) | medium | outbound | The relay put an envelope address with CR LF into MAIL and RCPT as it was: `you\r\nRCPT TO:<postmaster>...` named the next hop a second recipient; a bare LF and an HT went on the wire too | 4 | [Vanaheimr/Hermod#448](https://github.com/Vanaheimr/Hermod/pull/448) |
| [O-40](#o-40) | low | SMTPUTF8 | The relay did not take a message for an internationalized one whose UTF-8 is in the header fields of its body parts only, and dropped the SMTPUTF8 the client had given it | 6 | [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) |
| [O-41](#o-41) | medium | outbound | A recipient refused for now, of a message another recipient of which was accepted or refused for good, was forgotten when the relay crashed or was stopped right after the attempt: no retry, no bounce | 5 | [Vanaheimr/Hermod#548](https://github.com/Vanaheimr/Hermod/pull/548) |
| [O-42](#o-42) | medium | outbound | A recipient refused for now, of a message another recipient of which was accepted or refused for good, was tried again at once, or after a minute, not after the retry interval | 7 | [Vanaheimr/Hermod#551](https://github.com/Vanaheimr/Hermod/pull/551) |
| [O-43](#o-43) | low | outbound | Such a recipient was tried once more when the attempts or the time in the queue the operator allows were used up | 5 | [Vanaheimr/Hermod#551](https://github.com/Vanaheimr/Hermod/pull/551) |
| [O-44](#o-44) | low | outbound | The timer for a reply began again with every piece of it that came, as in C-33 | 8 | [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) |
| [O-45](#o-45) | medium | outbound | A next hop that answered STARTTLS with 220 and did not go on with the TLS handshake was waited for without end | 3 | [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) |
| [O-46](#o-46) | low | REQUIRETLS | A message with "TLS-Required: No" did not go out when the TLS handshake failed | 9 | [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) |
| [O-47](#o-47) | low | outbound | Without any TLS policy, a next hop whose TLS handshake fails never got a message: deferred at every try, and bounced in the end | 4 | [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) |
| [O-48](#o-48) | medium | relay queue | A message whose attempt ended while the disk was full was never tried again, nor bounced, until the relay was started anew | 5 | [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) |
| [O-49](#o-49) | medium | relay queue | One failure of the queue at a retry check ended the retries of every message | 4 | [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) |
| [O-50](#o-50) | low | relay queue | A message that had arrived was sent again when the relay could not note that at its first try | 3 | [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) |
| [O-51](#o-51) | medium | DKIM | With a signing domain or a selector configured in U-labels, every message the relay signs has them in its signature - and goes to no server without SMTPUTF8 | 3 | [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) |
| [O-52](#o-52) | medium | outbound | When the message fails, the replies to the recipients refused before it are forgotten | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-53](#o-53) | medium | queue | A backlog for one domain keeps the retries for every other one waiting | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-54](#o-54) | medium | outbound routing | An MX host with an underscore in its name is not looked up, and the message bounces | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-55](#o-55) | low | queue | A delay is reported again after every start of the relay | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-56](#o-56) | medium | outbound | A 554 to EHLO at the first MX host bounces the message: the others are not tried | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-57](#o-57) | low | outbound | A recipient refused for good is tried again when the connection is lost after it | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [O-58](#o-58) | low | TLS | The relay closes a TLS connection without close_notify | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-59](#o-59) | low | SIZE | The relay does not declare the size of a message | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-60](#o-60) | low | REQUIRETLS | TLS-Required with white space before its colon is not read | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-61](#o-61) | low | outbound | A reply code that is out of range is a failure for now | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-62](#o-62) | low | message format | A message to blind copies alone is queued without a destination field | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-63](#o-63) | medium | AUTH | A mechanism the smart host refuses is not followed by another | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-64](#o-64) | low | AUTH | The relay sends the user name for the smart host as it is in the configuration | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-65](#o-65) | medium | queue | A look at the queue reads every message that is due into memory | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-66](#o-66) | medium | outbound | A smart host that does not let the relay sign in has every message returned | 4 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [O-67](#o-67) | medium | queue | A backlog for a destination that is away keeps the others from their retries | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-68](#o-68) | low | queue | The statistics of the queue count messages twice or not at all | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-69](#o-69) | medium | MX | The number of hosts tried for one message has no limit | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-70](#o-70) | medium | queue | Every message that is due or new is held in memory | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-71](#o-71) | medium | MX | The relay finds itself among the MX hosts by name only | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-72](#o-72) | low | log | A next hop writes control characters into the log of the relay | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-73](#o-73) | medium | queue | A look at the queue reads every octet of every message in it | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [O-74](#o-74) | medium | queue | A second queue on the same directory delivers a message again | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-11](#c-11) | low | client | One refused recipient stopped the message for all | 1 | [Vanaheimr/Hermod#131](https://github.com/Vanaheimr/Hermod/pull/131) |
| [C-12](#c-12) | medium | SCRAM client | A 235 without the server-final-message was taken as success: the server never proved it knows the password | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [C-13](#c-13) | low | SCRAM client | The client did not normalize the password (SASLprep) | 1 | [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284) |
| [C-14](#c-14) | low | client | The submission client waited 30 seconds for the reply to the end of data: a slow server got the message twice | 1 | [Vanaheimr/Hermod#289](https://github.com/Vanaheimr/Hermod/pull/289) |
| [C-15](#c-15) | medium | client | A reply code was read by its exact value: a 252 to MAIL or RCPT, a 350 to DATA, a 251 to the end of data failed the message | 5 | [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293) |
| [C-16](#c-16) | low | client | A client named in U-labels said EHLO with them | 1 | [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294) |
| [C-17](#c-17) | low | client | AUTH PLAIN went with its initial response, however long: an AUTH line of more than 512 octets | 1 | [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298) |
| [C-18](#c-18) | low | client | A SCRAM challenge that is no base64 was not cancelled with "*": the client threw, and its QUIT was taken for the response | 2 | [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298) |
| [C-19](#c-19) | medium | REQUIRETLS | The submission client gave a REQUIRETLS message to a server without REQUIRETLS, and left the option out | 1 | [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305) |
| [C-20](#c-20) | medium | SMTPUTF8 | The submission client sent an internationalized message to a server without SMTPUTF8 - UTF-8 addresses in MAIL and RCPT, UTF-8 in the header | 4 | [Vanaheimr/Hermod#309](https://github.com/Vanaheimr/Hermod/pull/309) |
| [C-21](#c-21) | low | SMTPUTF8 | The submission client asked for SMTPUTF8 for a message whose only non-ASCII octets are in an 8-bit body | 1 | [Vanaheimr/Hermod#309](https://github.com/Vanaheimr/Hermod/pull/309) |
| [C-22](#c-22) | medium | DSN | ENVID went on MAIL as the caller gave it, not as xtext: a space, "=" or "+" made it another parameter or another value, a line break another command - a recipient of the ENVID's making | 7 | [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311) |
| [C-23](#c-23) | low | DSN | RET without NOTIFY and ENVID was left out: the failed DSN returned the whole message | 2 | [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311) |
| [C-24](#c-24) | low | DSN | NOTIFY=NEVER could not be asked for: `DsnNotify.Never` was taken for no request, and the failed DSNs came | 2 | [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311) |
| [C-25](#c-25) | low | client | Binary data went as BODY=8BITMIME to a server that offers BINARYMIME | 2 | [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) |
| [C-26](#c-26) | medium | client | Binary data - a line of more than 998 octets, a NUL - went to a server without BINARYMIME | 4 | [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) |
| [C-27](#c-27) | medium | client | Two recipients whose local-parts differed in case alone were one: `Smith` and `smith` got one RCPT, and one of them nothing | 4 | [Vanaheimr/Hermod#377](https://github.com/Vanaheimr/Hermod/pull/377) |
| [C-28](#c-28) | low | client | A SCRAM server-first-message with m= was taken: the client signed in and sent the message, where RFC 5802 §5.1 has m= "MUST cause authentication failure" | 2 | [Vanaheimr/Hermod#441](https://github.com/Vanaheimr/Hermod/pull/441) |
| [C-29](#c-29) | medium | client | An envelope address with CR LF went into MAIL and RCPT as it was: `you@scripted.test\r\nRCPT TO:<postmaster` named the server a second recipient; a bare CR, a bare LF, an HT went on the wire too | 6 | [Vanaheimr/Hermod#448](https://github.com/Vanaheimr/Hermod/pull/448) |
| [C-30](#c-30) | medium | client | An EHLO the server refused inside TLS - 554, 421, 451, 550 - was taken for one: the client went on with MAIL, RCPT and DATA, and the message was delivered in a session the server had not opened | 4 | [Vanaheimr/Hermod#452](https://github.com/Vanaheimr/Hermod/pull/452) |
| [C-31](#c-31) | low | client | The SCRAM-SHA-256 client took i=+4096, i= 4096 and i=04096 for 4096 and signed in; to i=0 and i=-1 it answered with QUIT, not "*" | 5 | [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) |
| [C-32](#c-32) | low | SMTPUTF8 | The submission client did not take a message for an internationalized one whose UTF-8 is in the header fields of its body parts - `filename="Übung.txt"`: it went without SMTPUTF8, and to a server that does not offer it | 6 | [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) |
| [C-33](#c-33) | low | client | The timer for a reply began again with every piece of it that came: a server that sends a little now and then was waited for without end | 8 | [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) |
| [C-34](#c-34) | medium | client | A message sent by BDAT had to be sent whole within one timer, however large it was: 5 minutes on Linux, 10 on Windows | 4 | [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) |
| [C-35](#c-35) | low | client | A message is sent with the Return-Path it was received with | 10 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [C-36](#c-36) | low | client | MailSender passes over a recipient without a domain, and reports nothing | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [C-37](#c-37) | low | client | SMTPUTF8 with a parameter is not recognised by the submission client | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [C-38](#c-38) | low | TLS | The submission client closes a TLS connection without close_notify | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-39](#c-39) | low | SCRAM | The user name is sent as it was typed | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-40](#c-40) | medium | PIPELINING | A large group of commands and its replies block each other | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-41](#c-41) | medium | SCRAM | The client computes as many iterations as a server asks for | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-42](#c-42) | low | AUTH | A temporary failure to sign in is reported as a wrong password | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-43](#c-43) | low | message format | A message to blind copies alone is submitted without a destination field | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-44](#c-44) | medium | AUTH | A mechanism the server refuses is not followed by another | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-45](#c-45) | low | AUTH | PLAIN and LOGIN send the user name as it was typed | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-46](#c-46) | low | AUTH | A SCRAM extension that comes twice ends the sign-in with an exception | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-47](#c-47) | medium | replies | A refusal of MAIL, DATA or the message is reported without its code | 4 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-48](#c-48) | medium | client | The submission client cannot send to a server of TLS 1.2 | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-49](#c-49) | low | client | A submission server with an IPv6 address alone is not found, unless the client is told of IPv6 | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [C-50](#c-50) | low | null mailer | A message that is sent twice is an exception | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-51](#c-51) | medium | log | The password of AUTH PLAIN and LOGIN is in the trace log of the client | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-52](#c-52) | low | replies | A server that greets with a refusal is reported as a wrong login | 2 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-53](#c-53) | low | timeouts | A message that waited for another one too long has failed, and not timed out | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-54](#c-54) | low | DATA | Each line of a message is written, encrypted and sent by itself | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [C-55](#c-55) | low | log | Each line of a message is in the trace log of the client | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [D-1](#d-1) | **high** | reports | Bounces had CR CR LF line ends | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-4](#d-4) | **high** | reports | A message that mentions "multipart/report" or quotes a bounce failed without a bounce | 3 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-2](#d-2) | medium | reports | Every bounce had the same Message-ID, `System.Func`1[System.Guid]`, and an invalid boundary | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-3](#d-3) | medium | reports | NOTIFY=NEVER, SUCCESS or DELAY still got a bounce | 6 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-5](#d-5) | medium | reports | A message given up on was reported as "delayed ... will be retried" | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-6](#d-6) | medium | reports | Status guessed by substring, Diagnostic-Code not the reply | 4 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-12](#d-12) | medium | reports | The relay added RET=FULL and NOTIFY=FAILURE the client had not given | 2 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-7](#d-7) | low | reports | Original-Recipient was the Final-Recipient; ORCPT was ignored | 2 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-8](#d-8) | low | reports | No Original-Envelope-Id in bounces; ENVID not xtext-decoded | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-9](#d-9) | low | reports | RET=HDRS was ignored | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-10](#d-10) | low | reports | Delay notices: not DSNs, NOTIFY ignored, held back 4 h whatever the setting | 2 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-11](#d-11) | low | reports | A "relayed" DSN for every recipient once one asked for SUCCESS | 1 | [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) |
| [D-13](#d-13) | low | reports | The bounce of an SMTPUTF8 message had UTF-8 in message/delivery-status and in message/rfc822 | 2 | [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290) |
| [D-14](#d-14) | medium | REQUIRETLS | The bounce of a REQUIRETLS message returned the whole message, body and all, RET=FULL or none | 2 | [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305) |
| [D-15](#d-15) | low | REQUIRETLS | The bounce of a REQUIRETLS message was queued without REQUIRETLS | 1 | [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305) |
| [D-16](#d-16) | low | reports | A multi-line reply of the next hop lost its reply codes in Diagnostic-Code, and made a line of more than 998 characters | 6 | [Vanaheimr/Hermod#334](https://github.com/Vanaheimr/Hermod/pull/334) |
| [D-17](#d-17) | low | reports | The Remote-MTA of a next hop known by its address was no domain-literal: "dns; 127.0.0.1" | 2 | [Vanaheimr/Hermod#334](https://github.com/Vanaheimr/Hermod/pull/334) |
| [D-18](#d-18) | low | reports | The DSN of a message the queue stored here said "relayed", not "delivered", with a Remote-MTA "dns; local mail store" and a Diagnostic-Code of an SMTP reply nobody gave | 2 | [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) |
| [D-19](#d-19) | low | reports | The close delimiter of a DSN came right after a returned message whose last line was one control character or a character of no weight in a collation, with no CRLF after it - not at the beginning of a line | 5 | [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) |
| [D-20](#d-20) | low | reports | `DsnGenerator.Reply` took a text that began with `5`, a zero width space and `50` for one that began with the reply code 550, and transcribed it without the code | 4 | [Vanaheimr/Hermod#480](https://github.com/Vanaheimr/Hermod/pull/480) |
| [D-21](#d-21) | low | DSN | The bounce of a message with UTF-8 in the header fields of its body parts only returned it as message/rfc822, not message/global | 3 | [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) |
| [D-22](#d-22) | low | DSN | A returned message with UTF-8 in its header fields went back in 8bit to a server without SMTPUTF8, where RFC 6533 §4.5 has it encoded | 6 | [Vanaheimr/Hermod#542](https://github.com/Vanaheimr/Hermod/pull/542) |
| [D-23](#d-23) | medium | DSN | A report that was 8-bit or had a line of more than 998 octets - from the returned message, a UTF-8 address or a UTF-8 reply - was lost at a server without 8BITMIME or BINARYMIME: the sender did not learn that the message had failed | 8 | [Vanaheimr/Hermod#542](https://github.com/Vanaheimr/Hermod/pull/542) |
| [D-24](#d-24) | low | DSN | What the relay found out itself - no 8BITMIME, no STARTTLS, a certificate it does not trust - was reported as an SMTP reply of the next hop, named in Remote-MTA; once of one it had never connected to | 14 | [Vanaheimr/Hermod#545](https://github.com/Vanaheimr/Hermod/pull/545) |
| [D-25](#d-25) | low | DSN | A reply of several lines to the connection, EHLO or AUTH was put on one line in Diagnostic-Code, its reply codes after the first left out | 5 | [Vanaheimr/Hermod#545](https://github.com/Vanaheimr/Hermod/pull/545) |
| [D-26](#d-26) | medium | DSN | A bounce, or a "relayed" or "delivered" DSN, was never written when the relay crashed or was stopped right after the attempt: the message counted as done before its report was queued | 11 | [Vanaheimr/Hermod#548](https://github.com/Vanaheimr/Hermod/pull/548) |
| [D-27](#d-27) | medium | DSN | The bounces of a relay named in U-labels are internationalized messages: a sender whose server does not offer SMTPUTF8 gets none | 4 | [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) |
| [D-28](#d-28) | low | DSN | A failed delivery is reported with the status 2.0.0 | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [D-29](#d-29) | low | DSN | A report on an internationalized message writes the original recipient in escapes | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [D-30](#d-30) | low | DSN | The sender of a message that is held back does not hear of the delay | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [D-31](#d-31) | low | REQUIRETLS | The report on a local delivery goes without the REQUIRETLS of its message | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [M-1](#m-1) | **high** | MTA-STS | `*.example.com` matched `example.com` and `foo.bar.example.com` | 7 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-2](#m-2) | medium | MTA-STS | Any TXT record containing "v=STSv1" announced a policy | 7 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-3](#m-3) | medium | MTA-STS | A policy needed only a mode; enforce without mx allowed every MX | 8 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-4](#m-4) | medium | MTA-STS | Policy redirects were followed | 2 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-5](#m-5) | medium | MTA-STS | A new policy went unseen until max_age; no matching MX failed for good at once | 3 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-6](#m-6) | low | MTA-STS | Through a smart host, the recipient domain's policy was applied to it | 1 | [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) |
| [M-7](#m-7) | low | MTA-STS | A policy host that failed was asked again at every delivery, not after five minutes for the same id | 2 | [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) |
| [M-8](#m-8) | low | MTA-STS | An IPv6 address literal was looked up for an MTA-STS policy, as a domain | 1 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [M-9](#m-9) | medium | MTA-STS | A cached policy was not refreshed before it expired: a policy host kept from answering at that moment removed the policy | 2 | [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) |
| [M-10](#m-10) | low | MTA-STS | A policy without a media type counted | 1 | [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) |
| [M-11](#m-11) | low | MTA-STS | A policy whose charset parameter was not UTF-8 or US-ASCII was read in that charset - and did not count | 2 | [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) |
| [M-12](#m-12) | medium | MTA-STS | A certificate with the host in its common name alone is valid under a policy | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [M-13](#m-13) | medium | MTA-STS | A policy that is delegated as RFC 8461 describes it is not found | 2 | [Vanaheimr/Hermod@cfcb2c3c](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c) |
| [M-14](#m-14) | medium | MTA-STS | TLSA records that cannot be used set an enforced policy aside | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [N-3](#n-3) | **high** | DANE | DANE-TA accepted any certificate of the trust anchor, whatever its name | 3 | [Vanaheimr/Hermod#136](https://github.com/Vanaheimr/Hermod/pull/136) |
| [N-4](#n-4) | medium | DANE | Secure but unusable TLSA records made delivery impossible | 2 | [Vanaheimr/Hermod#136](https://github.com/Vanaheimr/Hermod/pull/136) |
| [N-1](#n-1) | **high** | DANE | A failed TLSA lookup was taken as "no TLSA records" | 4 | [Vanaheimr/Hermod#144](https://github.com/Vanaheimr/Hermod/pull/144) |
| [N-2](#n-2) | **high** | DANE | An empty TLSA answer in a signed zone was believed without a proof | 3 | [Vanaheimr/Hermod#144](https://github.com/Vanaheimr/Hermod/pull/144) |
| [N-5](#n-5) | medium | DANE | DANE-TA depended on the platform downloading issuers: with an unreachable AIA URL, ~15 s of waiting | 1 | [Vanaheimr/Hermod#149](https://github.com/Vanaheimr/Hermod/pull/149) |
| [N-7](#n-7) | medium | DANE | A smart host that is a CNAME was looked up for TLSA records under its own name only, and named so in SNI: TLSA records at its expanded name did not apply | 4 | [Vanaheimr/Hermod#370](https://github.com/Vanaheimr/Hermod/pull/370) |
| [N-6](#n-6) | low | DANE | After an MX lookup that was not secure, the next-hop domain still counted as a reference identifier of a DANE-TA name check | 1 | [Vanaheimr/Hermod#370](https://github.com/Vanaheimr/Hermod/pull/370) |
| [N-8](#n-8) | **high** | DANE | DANE-TA took the anchor's place in the chain for a certification path: a certificate the anchor did not sign, one issued by a certificate that is no authority, and an expired one were accepted | 3 | [Vanaheimr/Hermod#371](https://github.com/Vanaheimr/Hermod/pull/371) |
| [N-9](#n-9) | medium | DANE | An MX answer that did not validate - "bogus" - was used as any other: the message went to the host it named | 1 | [Vanaheimr/Hermod#371](https://github.com/Vanaheimr/Hermod/pull/371) |
| [N-10](#n-10) | medium | DANE | With DANE on, an IPv6 address literal was looked up for TLSA records as a domain name: the lookup failed, and the message was delayed at every attempt | 1 | [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) |
| [N-11](#n-11) | low | DANE | A certificate that matches only the SHA-256 record is accepted beside a SHA-512 record it does not match | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [N-12](#n-12) | medium | DANE | A TLSA record with a digest of a wrong length counts as usable: nothing is delivered | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [N-13](#n-13) | medium | DANE | Under DANE-TA a certificate for another purpose authenticates a mail server | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [N-14](#n-14) | medium | DANE | A trust anchor that is in the TLSA record, and not in the handshake, is not used | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [N-15](#n-15) | medium | DANE | A TLSA record at an alias in a signed zone is passed over when the host behind it is in no signed zone | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [V-1](#v-1) | medium | inbound | A DKIM key record without its optional `v=DKIM1` was not found: the signature failed | 1 | [Vanaheimr/Hermod#258](https://github.com/Vanaheimr/Hermod/pull/258) |
| [V-2](#v-2) | low | inbound | Authentication-Results of a null sender: `smtp.mailfrom=<>`, not the HELO identity SPF checked | 1 | [Vanaheimr/Hermod#259](https://github.com/Vanaheimr/Hermod/pull/259) |
| [P-1](#p-1) | low | outbound | `PublicAddressesOnly` took the IPv4 documentation ranges (RFC 5737) for public | 3 | [Vanaheimr/Hermod#257](https://github.com/Vanaheimr/Hermod/pull/257) |
| [P-2](#p-2) | low | DKIM signing | `DkimSigner` signed with, and the key generators made, RSA keys of fewer than 1024 bits | 2 | [Vanaheimr/Hermod#281](https://github.com/Vanaheimr/Hermod/pull/281) |
| [P-3](#p-3) | low | DKIM signing | `DkimKeyGenerator` wrote the key record as one character-string of 410 characters | 1 | [Vanaheimr/Hermod#281](https://github.com/Vanaheimr/Hermod/pull/281) |
| [P-4](#p-4) | medium | DKIM signing | The signer and the ARC sealer took the same octets and characters for white space: a relayed message in Polish, Russian or French was signed so that it failed at every verifier | 8 | [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) |
| [P-5](#p-5) | low | DKIM signing | A signer configured with c=relaxed hashed the body relaxed: the signature it wrote failed at every verifier | 1 | [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) |
| [P-6](#p-6) | low | DKIM signing | The signer signed From only when the configuration named it: without it, a signature every verifier ignores | 2 | [Vanaheimr/Hermod#352](https://github.com/Vanaheimr/Hermod/pull/352) |
| [P-7](#p-7) | low | DKIM signing | The signer hashed a body "simple" whose last line is a control character as no line: its signature failed with every other verifier | 4 | [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) |
| [P-8](#p-8) | low | outbound | Three IPv6 prefixes that are not global pass as public addresses | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [P-9](#p-9) | medium | smart host | TLSA records that cannot be used have the password go to any certificate | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [P-10](#p-10) | low | smart host | The relay signs in over RSA key transport | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [R-1](#r-1) | medium | DMARC reports | The aggregate XML lacked sp, fo, envelope_from and the SPF scope, which Appendix C requires | 4 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-2](#r-2) | medium | DMARC reports | The size limit of a report URI (`!10m`) was cut off and ignored | 1 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-3](#r-3) | low | DMARC reports | The Report-ID of the subject was no msg-id | 1 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-4](#r-4) | low | DMARC reports | The rua of the destination's own record did not replace the policy domain's | 1 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-5](#r-5) | medium | DMARC reports | Failure reports lacked Identity-Alignment and SPF-DNS (REQUIRED) | 2 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-6](#r-6) | low | DMARC reports | fo=1 was ignored: only DMARC failures were reported | 1 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-7](#r-7) | low | DMARC | p=reject with pct=0 let a failing message through as p=none, not quarantined | 1 | [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) |
| [R-8](#r-8) | medium | DMARC reports | A line break in a rua or ruf URI went into the report: a Bcc field of its own, a recipient with a line break in it - and into RCPT TO | 3 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [R-9](#r-9) | low | DMARC reports | A mailto URI was taken for an address: percent-encoding not decoded, its header fields part of the domain | 2 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [R-10](#r-10) | medium | DMARC reports | A line break in the SPF record made a field of the failure report of its own: "Identity-Alignment: dkim, spf" | 3 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [R-11](#r-11) | low | DMARC reports | Original-Mail-From was no reverse-path: the address without its angle brackets | 1 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [R-12](#r-12) | low | DMARC reports | An IPv6 Source-IP was no IPv6 address literal: no "IPv6:" | 1 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [R-13](#r-13) | medium | DMARC reports | A failure report was sent in answer to an ARF report | 3 | [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) |
| [R-14](#r-14) | low | DMARC reports | A failure report was labelled Auto-Submitted: auto-generated | 3 | [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) |
| [R-15](#r-15) | low | DMARC reports | A DKIM failure report said `Auth-Failure: signature` of every failed signature: of a body hash that did not match, of a revoked key too | 2 | [Vanaheimr/Hermod#411](https://github.com/Vanaheimr/Hermod/pull/411) |
| [R-16](#r-16) | low | DMARC reports | A failure report had one SPF-DNS field, for the record at the domain: none for the record its redirect= or include: named | 3 | [Vanaheimr/Hermod#411](https://github.com/Vanaheimr/Hermod/pull/411) |
| [R-17](#r-17) | low | DMARC reports | A record of the aggregate report had one dkim result at most, of a passing signature: a signature that failed, or could not be evaluated, was not reported, nor a second one that passed | 4 | [Vanaheimr/Hermod#416](https://github.com/Vanaheimr/Hermod/pull/416) |
| [R-18](#r-18) | low | DMARC reports | A disposition the pct= sampled out gave no reason: quarantine under p=reject, none under p=quarantine, with no `sampled_out` | 2 | [Vanaheimr/Hermod#416](https://github.com/Vanaheimr/Hermod/pull/416) |
| [R-19](#r-19) | low | DMARC reports | A fo= outside its syntax asked for no failure report at all: fo=ds, fo=2, fo=x - not the default, 0 | 3 | [Vanaheimr/Hermod#421](https://github.com/Vanaheimr/Hermod/pull/421) |
| [R-20](#r-20) | low | DMARC reports | The reporting period of an aggregate report was not on hour boundaries: it ended when the reporter happened to run, 13:54:17 today | 1 | [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) |
| [R-21](#r-21) | medium | DMARC reports | One message with a control character in the d= or s= of its DKIM signature - anybody can write one - and the domain got no aggregate report for the whole period | 7 | [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) |
| [R-22](#r-22) | low | DMARC reports | A failure report on a message with 8-bit header fields, or a U-label in its signature, was 8-bit data labelled 7bit - and lost at a server without 8BITMIME | 6 | [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) |
| [R-23](#r-23) | medium | DMARC reports | A failure report on a message with a header line of more than 998 octets had that line as well - and was lost at a server without BINARYMIME | 3 | [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) |
| [R-24](#r-24) | low | DMARC reports | The header in a failure report was not a copy: octets that are not UTF-8 were U+FFFD | 2 | [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) |
| [R-25](#r-25) | medium | DMARC reports | The DMARC reports of a server named in U-labels are internationalized messages, sent from an internationalized address | 9 | [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) |
| [R-26](#r-26) | medium | DMARC reports | A report for an address whose domain is percent-encoded in rua or ruf goes to it in U-labels - and to no server without SMTPUTF8 | 5 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [R-27](#r-27) | medium | DMARC reports | The consent of a destination whose domain is percent-encoded is asked for under its U-labels, and not found: it gets no report | 3 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [R-28](#r-28) | low | DMARC reports | Two mailboxes of rua whose local-parts differ in case get one report; one mailbox whose domain is written in both forms gets two | 2 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [R-29](#r-29) | low | DMARC reports | The error report on a domain with many destinations has a line of more than 998 characters | 1 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [R-30](#r-30) | medium | DMARC reports | No aggregate report is valid by the schema of RFC 9990 | 5 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-31](#r-31) | low | DMARC reports | A disposition one level below the policy has no reason policy_test_mode | 2 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-32](#r-32) | low | DMARC reports | The report does not tell np=, t= and how the record was found, nor that a message passed an enforcing policy, and repeats an fo= without a ruf= | 7 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-33](#r-33) | low | DMARC reports | A report larger than the size behind its address is not sent, and an error report in its place | 2 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-34](#r-34) | medium | DMARC reports | A customer of a registry has the reports on it sent to another customer, who was not asked | 2 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-35](#r-35) | medium | DMARC reports | The ruf= of a public suffix gets the failure reports of its customers | 1 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [R-36](#r-36) | low | DMARC reports | The source_ip of a link-local client has its zone in it | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [R-37](#r-37) | low | DMARC reports | A report of a day is lost over an error of a second | 3 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [T-1](#t-1) | medium | TLS-RPT | Two records, a record not beginning with `v=TLSRPTv1;`, or `v=tlsrptv1` still named destinations | 3 | [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) |
| [T-2](#t-2) | low | TLS-RPT | No policy-string in the JSON | 1 | [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) |
| [T-3](#t-3) | medium | TLS-RPT | Under an MTA-STS policy in testing mode, a certificate that failed the policy was reported as a success | 1 | [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) |
| [T-4](#t-4) | low | TLS-RPT | Through a smart host, the session was reported to the recipient's domain, under the smart host's policy | 1 | [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) |
| [T-5](#t-5) | medium | TLS-RPT | A line break in an rua URI went into the report: a Bcc field of its own, a recipient with a line break in it - and into RCPT TO | 2 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [T-6](#t-6) | low | TLS-RPT | A mailto URI was taken for an address: percent-encoding not decoded, its header fields part of it | 2 | [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) |
| [T-7](#t-7) | medium | TLS-RPT | A TLS report sent by SMTP honored MTA-STS and DANE failures: to a next hop whose TLS failed its policy the report waited, as any other message | 2 | [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) |
| [T-8](#t-8) | low | TLS-RPT | An MTA-STS policy that could not be fetched or was not valid was not reported - the session counted as a success without a policy | 3 | [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) |
| [T-9](#t-9) | low | TLS-RPT | A failure reported as certificate-not-trusted or validation-failure had no failure-reason-code | 2 | [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) |
| [T-10](#t-10) | low | TLS-RPT | A policy fetch that failed while a cached policy applied was not reported | 2 | [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) |
| [T-11](#t-11) | low | TLS-RPT | A secure TLSA RRset none of whose records was usable was reported as a success under no-policy-found, not as tlsa-invalid | 2 | [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) |
| [T-12](#t-12) | low | TLS-RPT | A TLS report covered the time since the last one, not a full UTC day: the sessions of yesterday reported up to 13:54:18 today | 1 | [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) |
| [T-13](#t-13) | low | TLS-RPT | A failed TLS handshake was reported as a certificate that is not trusted, or not at all when the connection was closed | 3 | [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) |
| [T-14](#t-14) | medium | TLS-RPT | The session a TLS report was delivered by was counted in the next report: every report was the reason for another one a day later | 4 | [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) |
| [T-15](#t-15) | low | TLS-RPT | The DKIM signature of a TLS report did not cover TLS-Report-Domain and TLS-Report-Submitter | 2 | [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) |
| [T-16](#t-16) | low | TLS-RPT | The mx-host of an MTA-STS policy was the hosts connected to, not the patterns of the policy | 3 | [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) |
| [T-17](#t-17) | medium | TLS-RPT | A domain whose enforce policy named none of its MX hosts got no mail, and its TLS report did not say so | 2 | [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) |
| [T-18](#t-18) | medium | TLS-RPT | Without a policy, a next hop that offered no STARTTLS, or refused it, was in no TLS report | 3 | [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) |
| [T-19](#t-19) | low | TLS reports | A TLS report names a sending MTA configured in U-labels by them: in its filename, its Subject, TLS-Report-Submitter and Message-ID | 4 | [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) |
| [T-20](#t-20) | medium | TLS reports | A TLS report for an address whose domain is percent-encoded in rua goes to it in U-labels - and to no server without SMTPUTF8 | 3 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [T-21](#t-21) | medium | TLS reports | A TLS report goes out without a DKIM signature of the reporting domain, and nobody may read it | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [T-22](#t-22) | low | TLS reports | A TLS report is tried for five days, as any mail | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [T-23](#t-23) | low | TLS reports | `TLS-Report-Submitter` is the server, not the domain of the contact-info | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [T-24](#t-24) | low | TLS-RPT | A report with a foreign character in its base64 is lost | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [T-25](#t-25) | low | TLS-RPT | The file of a report is named after the calendar of the culture | 3 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [T-26](#t-26) | low | TLS-RPT | A lookup that fails when the report is due loses the report of the day | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [T-27](#t-27) | medium | TLS | On Windows the submission port agrees to RSA key transport, and to CBC without encrypt-then-MAC | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [T-28](#t-28) | low | TLS-RPT | A record with many addresses gets as many reports | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [T-29](#t-29) | low | TLS-RPT | A TLS report the queue could not take is lost | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [Q-1](#q-1) | low | MT-PRIORITY | `+3`, `-0`, `05` were taken | 3 | [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) |
| [Q-2](#q-2) | low | MT-PRIORITY | MT-PRIORITY twice was taken | 1 | [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) |
| [Q-3](#q-3) | medium | MT-PRIORITY | A client nobody vouched for raised its own priority | 1 | [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) |
| [Q-4](#q-4) | low | MT-PRIORITY | No PRIORITY clause in Received | 1 | [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) |
| [Q-5](#q-5) | low | MT-PRIORITY | A server running under he-IL, fa-IR or ar-SA took MT-PRIORITY=-3 for 0, and one under sv-SE wrote `PRIORITY −3`, with U+2212, into the Received field | 4 | [Vanaheimr/Hermod#475](https://github.com/Vanaheimr/Hermod/pull/475) |
| [Q-6](#q-6) | medium | MT-PRIORITY | The clients wrote a lowered priority with the minus sign of the current culture: `MT-PRIORITY=−3` under sv-SE, with a mark of direction before it under he-IL, fa-IR and ar-SA - no esmtp-value, and refused by a server that checks the grammar | 4 | [Vanaheimr/Hermod#475](https://github.com/Vanaheimr/Hermod/pull/475) |
| [Q-7](#q-7) | low | MT-PRIORITY | The reports on a message - bounces, "delayed", "relayed" and "delivered" DSNs - were queued with priority 0, whatever priority the message had | 6 | [Vanaheimr/Hermod#483](https://github.com/Vanaheimr/Hermod/pull/483) |
| [Q-8](#q-8) | low | MT-PRIORITY | A message of priority 0 was relayed without MT-PRIORITY to a next hop that announced the extension - one sent with `MT-PRIORITY=0`, one whose `MT-PRIORITY=5` the server lowered to 0, one without the parameter | 3 | [Vanaheimr/Hermod#485](https://github.com/Vanaheimr/Hermod/pull/485) |
| [L-1](#l-1) | medium | limits | 100 recipients per session, not per message: the second message ran short | 1 | [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) |
| [L-2](#l-2) | low | limits | The 421/554 of a connection refused at accept ended in a bare LF on Linux | 1 | [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) |
| [L-3](#l-3) | low | limits | After a 554 greeting the connection was closed, not held for QUIT | 1 | [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) |
| [L-4](#l-4) | low | limits | After a 421 to AUTH the connection stayed open | 1 | [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) |
| [L-5](#l-5) | medium | limits | An IPv6 address the operator blocks is let in, when it is not written as .NET writes it | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [L-6](#l-6) | medium | limits | The next address of an IPv6 host's own /64 escapes every limit per client | 4 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [L-7](#l-7) | medium | files | Mail and password hashes are readable for every user of the machine | 3 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [L-8](#l-8) | medium | memory | The MTA-STS policies of one domain fill the memory | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [L-9](#l-9) | low | memory | A message in a message is copied at every level | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [L-10](#l-10) | medium | memory | A message of very many header fields takes fifty times its size in memory | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [L-11](#l-11) | low | memory | Chunks that were given up stay in the memory of the session | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [A-1](#a-1) | **high** | ARC | No limit of 50 ARC sets; `i=2147483647` kept the validator counting forever, on every unauthenticated message | 2 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [A-2](#a-2) | medium | ARC | An ARC-Seal with an h= tag was accepted | 1 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [A-3](#a-3) | low | ARC | A tag twice in an ARC tag-list: the last one counted (`cv=fail; cv=pass` passed) | 1 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [A-4](#a-4) | low | ARC | The sealer sealed a chain whose last seal said cv=fail once more | 1 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [A-5](#a-5) | low | ARC | The sealer's AMS signed the ARC header fields it was configured to | 1 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [A-6](#a-6) | low | ARC | The ARC-Message-Signature was not read as a DKIM-Signature: no c= was relaxed/relaxed, c=relaxed was relaxed/relaxed, a bh= with white space failed | 4 | [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) |
| [A-7](#a-7) | low | ARC | The sealer's AMS signed From only when the configuration named it: without it, an AMS that does not sign the author | 2 | [Vanaheimr/Hermod#352](https://github.com/Vanaheimr/Hermod/pull/352) |
| [A-8](#a-8) | medium | ARC | The key of an ARC signature was taken without the checks of a DKIM key: a chain sealed with a key of 512 bits passed, as did one whose key record says h=sha1, s=other or k=ed25519, names k= twice or v= after k= | 6 | [Vanaheimr/Hermod#399](https://github.com/Vanaheimr/Hermod/pull/399) |
| [A-9](#a-9) | low | ARC | An ARC set DKIM would not take passed: an AMS or an AS without a=, an AMS that does not sign From | 3 | [Vanaheimr/Hermod#399](https://github.com/Vanaheimr/Hermod/pull/399) |
| [A-10](#a-10) | low | ARC | An ARC set whose d= or s= is in U-labels failed: its key was looked up under the UTF-8 octets read as Latin-1, not under the A-labels | 2 | [Vanaheimr/Hermod#402](https://github.com/Vanaheimr/Hermod/pull/402) |
| [A-11](#a-11) | low | ARC | The values of the tags of an AMS and an AS were not checked as DKIM's: a t= of letters, an x= not after t=, an l= of letters or longer than the body, a q= of no known method passed | 10 | [Vanaheimr/Hermod#402](https://github.com/Vanaheimr/Hermod/pull/402) |
| [A-12](#a-12) | low | ARC | The sealer wrote the AAR of a hop that authenticated nothing as `i=1; forwarder.example` - neither a result nor "none" after the authserv-id | 2 | [Vanaheimr/Hermod#441](https://github.com/Vanaheimr/Hermod/pull/441) |
| [A-13](#a-13) | low | ARC | An AMS that hashes the body "simple" over a last line of a control character failed: the chain of a valid seal was "fail" | 4 | [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) |
| [A-14](#a-14) | low | ARC | An ARC set whose i= was written `+1` or `+01` - no position - passed as the set of instance 1 | 2 | [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) |
| [A-15](#a-15) | medium | ARC | An ARC chain fails when a hop reports two DKIM signatures: its AAR is read as a tag-list | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-16](#a-16) | low | ARC | A comment beside the instance of an ARC header field makes the chain fail | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-17](#a-17) | low | ARC | The names of ARC tags are read without their case: "B=" is a second "b=", "CV=" is a cv= | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-18](#a-18) | low | ARC | A sealer configured in U-labels writes d= and s= in them | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-19](#a-19) | low | ARC | The sealer takes an RSA key of less than 1024 bits, and no verifier its seals | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-20](#a-20) | low | ARC | The AMS signs Authentication-Results, when the configuration names it | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-21](#a-21) | low | ARC | The AMS does not sign the DKIM signatures of the message | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [A-22](#a-22) | medium | ARC | An ARC set whose tag-list is none passes | 6 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [A-23](#a-23) | low | ARC | An ARC-Message-Signature that covers an ARC-Seal passes | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [A-24](#a-24) | low | ARC | A key published as an RSAPublicKey is not read for ARC either | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [A-25](#a-25) | low | ARC | An ARC set has lines of more than 998 characters | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [V-3](#v-3) | medium | DKIM, ARC | rsa-sha1 signatures verified | 2 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [V-4](#v-4) | medium | DKIM, ARC | A signature whose b= tag came first never verified | 2 | [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) |
| [V-5](#v-5) | medium | SPF | A DNS error - SERVFAIL, a timeout - was taken for no record or no match: `none`, or `fail` under `-all`, never `temperror` | 6 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-6](#v-6) | low | SPF | `v=spf10` was taken for an SPF record, and of two SPF records the first | 3 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-7](#v-7) | low | SPF | The record was evaluated up to the term that matched; syntax errors after it, or a bad address before it, went unnoticed | 3 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-8](#v-8) | low | SPF | redirect= or exp= twice was no `permerror` | 2 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-9](#v-9) | low | SPF | `ptr` never matched | 2 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-10](#v-10) | low | SPF | `mx` with more than ten MX names took the first ten | 1 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-11](#v-11) | low | SPF | No limit on void lookups | 1 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-12](#v-12) | low | SPF | A client on an IPv4-mapped address matched no `ip4` or `a` | 2 | [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277) |
| [V-13](#v-13) | medium | DKIM verifier | A signature that did not sign From verified, and DMARC passed on it whatever From was put in | 2 | [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279) |
| [V-14](#v-14) | medium | DKIM verifier | Signatures with RSA keys of fewer than 1024 bits verified | 1 | [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279) |
| [V-15](#v-15) | low | DKIM verifier | A signature without v= or a=, or with v=2, verified | 3 | [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279) |
| [V-16](#v-16) | low | DKIM verifier | A signature whose i= was outside its d= verified | 1 | [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279) |
| [V-17](#v-17) | low | DKIM verifier | The key record's h=, s=, t=s and k= were not applied | 4 | [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279) |
| [V-18](#v-18) | medium | DMARC | A temporary error of SPF, with no signature passing, failed DMARC and applied p=reject | 1 | [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282) |
| [V-19](#v-19) | low | DMARC | A DNS error at the From domain's record fell back to the Organizational Domain's record | 1 | [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282) |
| [V-20](#v-20) | low | DMARC | Of two DMARC records the first was applied | 1 | [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282) |
| [V-21](#v-21) | low | DMARC | The version was not matched exactly: `v=dmarc1` and `v=DMARC1x` counted, `v = DMARC1` did not | 3 | [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282) |
| [V-22](#v-22) | low | DMARC | A record without a valid p=, or with an invalid sp=, and without rua was applied | 3 | [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282) |
| [V-23](#v-23) | medium | SPF | A sender domain in U-labels was looked up in U-labels: no record was found, "-all" was "none" | 3 | [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295) |
| [V-24](#v-24) | medium | DKIM verifier | A signature with d= in U-labels was checked against a key looked up under a mis-decoded name | 1 | [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295) |
| [V-25](#v-25) | medium | DMARC | The policy of an author domain in U-labels was looked up in U-labels: the domain's own p=reject was never found | 2 | [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295) |
| [V-26](#v-26) | medium | DKIM | c=relaxed was read as relaxed/relaxed, not relaxed/simple: a valid signature failed, and white space put into a signed body went unnoticed | 2 | [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) |
| [V-27](#v-27) | medium | DKIM | A DKIM-Signature with a tag named twice was taken, the last value of it applied - d= twice, the author's domain first, verified for the second | 3 | [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) |
| [V-28](#v-28) | low | DKIM | A key record with v=DKIM1 after another tag, or with a tag named twice, was used | 2 | [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) |
| [V-29](#v-29) | medium | DKIM | The relaxed canonicalization took octets 0xA0 and 0x85, and a form feed, for white space: a valid signature over a line in Polish, Russian or French that ends in ą, х or à failed | 7 | [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) |
| [V-30](#v-30) | low | DKIM | A bh= with white space in it - folded, as §3.5 allows - did not verify | 2 | [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) |
| [V-31](#v-31) | medium | DKIM | A DNS error at the lookup of the key was "no key": dkim=fail, not temperror, and p=reject refused the author's own signed mail while the DNS was down | 4 | [Vanaheimr/Hermod#349](https://github.com/Vanaheimr/Hermod/pull/349) |
| [V-32](#v-32) | low | DKIM | A signature that could not be evaluated - a required tag missing, v=2, no key record, a key record with a syntax error - was dkim=fail, not permerror | 6 | [Vanaheimr/Hermod#349](https://github.com/Vanaheimr/Hermod/pull/349) |
| [V-33](#v-33) | low | DKIM | A t= or x= of an unexpected value - not a number, an x= not after t= - verified as pass, not permerror | 6 | [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) |
| [V-34](#v-34) | low | DKIM | An l= of an unexpected value - not a number, larger than the body - verified as pass, not permerror | 3 | [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) |
| [V-35](#v-35) | low | DKIM | A q= without a query method the verifier knows - empty, dns without txt, a method of no one - verified as pass, not permerror | 3 | [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) |
| [V-36](#v-36) | low | SPF | The transformers of a macro not applied as RFC 7208 §7 has them - an upper-case R reversed nothing, a DIGIT of 0 was no error, a DIGIT of twenty digits a temperror | 4 | [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) |
| [V-37](#v-37) | low | SPF | A "/" as delimiter in the domain-spec of a or mx was a permerror | 3 | [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) |
| [V-38](#v-38) | low | SPF | %{p} was "unknown" also for a client with a validated name | 1 | [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) |
| [V-39](#v-39) | low | SPF | A domain of a single label was looked up and evaluated, not "none" at once: a sender at `workstation` was refused with 5.7.23 | 3 | [Vanaheimr/Hermod#388](https://github.com/Vanaheimr/Hermod/pull/388) |
| [V-40](#v-40) | low | SPF | The HELO identity was checked only for a null reverse-path, never beside the reverse-path's | 1 | [Vanaheimr/Hermod#388](https://github.com/Vanaheimr/Hermod/pull/388) |
| [V-41](#v-41) | medium | DMARC | An author the parser could not read was not checked by DMARC: a message from `"ceo<x"@` a domain with p=reject was delivered, and beside a second author DMARC passed on that one | 2 | [Vanaheimr/Hermod#392](https://github.com/Vanaheimr/Hermod/pull/392) |
| [V-42](#v-42) | low | DMARC | A pct= with a sign was read as a number: pct=-1 or pct=+0 sampled every failing message out of p=reject, and quarantined it | 3 | [Vanaheimr/Hermod#421](https://github.com/Vanaheimr/Hermod/pull/421) |
| [V-43](#v-43) | low | DKIM | The verifier canonicalized a body "simple" whose last line is a control character - a DOS end-of-file, an ESC, a DEL - as no line: a valid signature failed on its body hash | 4 | [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) |
| [V-44](#v-44) | low | SPF | The "l" and "o" macros split the sender at its first "@": for `"a@b"@email.example` `%{o}` was `b"@email.example`, and a record that names the sender's domain by it failed mail it lets through | 4 | [Vanaheimr/Hermod#493](https://github.com/Vanaheimr/Hermod/pull/493) |
| [V-45](#v-45) | medium | DMARC | A DMARC record between the author and the registered domain is not found, nor the one of a public suffix | 8 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-46](#v-46) | medium | DMARC | Two customers of a registry are one organization: the signature of one passes DMARC for the other | 5 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-47](#v-47) | medium | DMARC | np= is not read: mail from subdomains that do not exist has the policy of those that do | 5 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-48](#v-48) | medium | DMARC | t=y is not read: p=reject in test mode refuses mail | 4 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-49](#v-49) | low | DMARC | pct= still takes messages out of the policy | 2 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-50](#v-50) | medium | DMARC | A message is refused for p=reject alone | 1 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-51](#v-51) | low | DMARC | Authentication-Results does not name the policy by policy.dmarc | 3 | [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) |
| [V-52](#v-52) | low | DKIM | The key record DkimKeyGenerator writes has its name in U-labels | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [V-53](#v-53) | low | DKIM | A new DKIM key is saved over the private key that is there | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [V-54](#v-54) | low | SPF | a: and mx: with a "/" in the name are a permerror | 4 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-55](#v-55) | low | DMARC | A DMARC record with a tag twice is a policy: that of the last one | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-56](#v-56) | low | DKIM | Authentication-Results has one DKIM result, however many signatures there are | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-57](#v-57) | medium | DMARC | An author domain that is no host name is under no policy: p=reject is passed by | 4 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-58](#v-58) | medium | DKIM signing | The signature of the relay does not cover List-Unsubscribe-Post, Reply-To and Cc | 6 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-59](#v-59) | medium | DKIM verifier | A DKIM-Signature or a key record whose tag-list is none is used | 8 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-60](#v-60) | low | DKIM verifier | The i= of a signature is compared without decoding it | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [V-61](#v-61) | **high** | DKIM, DMARC | A DKIM key or a DMARC policy behind an alias to a name with an underscore is not found | 4 | [Vanaheimr/Hermod@cfcb2c3c](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c) |
| [V-62](#v-62) | medium | DKIM | A key published as an RSAPublicKey is not read | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [V-63](#v-63) | medium | SPF | The evaluation of a record has no limit of time | 1 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [E-1](#e-1) | **high** | message format | A comment after the address named the mailbox: `From: mallory@evil.example (<ceo@company.example>)` read as ceo@company.example, and was DKIM-signed for company.example | 7 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [I-1](#i-1) | **high** | TLS-RPT ingest | A gzip bomb was inflated whole, in memory and onto disk, before the reply to DATA | 1 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [I-2](#i-2) | **high** | DMARC reader | Deeply nested XML overflowed the stack and ended the process | 1 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [K-1](#k-1) | **high** | MDN | Read receipts were sent automatically to any address a message named - a third party, for a null reverse-path, to several | 4 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-2](#k-2) | **high** | MDN | A field folded onto many lines kept the session busy for a time that grew with the square of their number - 240000 lines, 34 seconds | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [G-1](#g-1) | **high** | PGP/MIME | A ciphertext was decrypted whether its MDC held or not, and without one at all (EFAIL) | 2 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [E-2](#e-2) | medium | message format | A date with nested comments took quadratic time: 16 KB of `((…))` held the parser for seconds, 1 MB for hours | 1 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-3](#e-3) | medium | message format | Header lines of more than 998 characters: a long word, a long header value, a long non-ASCII file name | 4 | [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) |
| [E-4](#e-4) | medium | message format | The older builders' boundary held `<`, which is no bchars | 1 | [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) |
| [E-5](#e-5) | medium | message format | `EMail.Parse` threw on delimiter lines with transport padding, and on a multipart without delimiters | 2 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [I-3](#i-3) | medium | TLS-RPT ingest | A quoted-printable report part was not decoded, so the report was lost | 1 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [I-4](#i-4) | medium | DMARC reader | XML in UTF-16, or in UTF-8 with a byte order mark, was no report | 3 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [K-3](#k-3) | medium | MDN | The MDN was sent from the recipient's address, not from the null reverse-path | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-4](#k-4) | medium | MDN | An MDN was answered with an MDN | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-5](#k-5) | medium | MDN | No Original-Recipient field, from the message's header or from ORCPT | 3 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [G-2](#g-2) | medium | PGP/MIME | A multipart/signed with a third, unsigned part verified as valid | 1 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [G-3](#g-3) | medium | PGP/MIME | An attached part was signed trimmed and sent untrimmed; 8 bit was signed as 8 bit | 2 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [E-6](#e-6) | low | message format | White space or a comment inside the time (obsolete) made the time 00:00:00 | 2 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-7](#e-7) | low | message format | `EMail.Parse` did not read obsolete zones (EST, PDT, UT) or comments in the time: Date was 0001-01-01 | 4 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-8](#e-8) | low | message format | An obsolete msg-id with CFWS (`<1234 @ local(blah) .machine .example>`) was kept as raw text | 1 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-9](#e-9) | low | message format | A reply to a parent without References but with In-Reply-To left the grandparent out of References | 1 | [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) |
| [E-10](#e-10) | low | message format | A part with an unknown Content-Transfer-Encoding was shown as the text of the message | 1 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-11](#e-11) | low | message format | Quoted-printable decoding kept trailing white space that RFC 2045 says must be deleted | 1 | [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) |
| [E-12](#e-12) | low | message format | `MimeMessageBuilder` wrote a second From, Date, Subject, Message-ID or To named among its further headers | 5 | [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) |
| [E-13](#e-13) | low | message format | The older builders wrote the List-ID description raw: 8-bit and with specials | 1 | [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) |
| [E-14](#e-14) | medium | message format | `EMail.Parse` read the media type and the name `boundary` with case: a `Multipart/Mixed` had no parts, a `Multipart/Signed` with a valid signature was "no signature", a `Multipart/Encrypted` could not be decrypted | 9 | [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) |
| [E-15](#e-15) | low | message format | `EMail.Parse` took white space around `=` and comments in the Content-Type for part of the names and values | 3 | [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) |
| [E-16](#e-16) | low | message format | `EMail.Parse` took a body for a multipart when its Content-Type held the text `boundary=`, not when it was a multipart: multipart/related had no parts, a text/plain lost what followed a line `--` | 2 | [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) |
| [E-17](#e-17) | low | MIME | A Content-ID with a comment was not read as a msg-id: the part its cid: URL names, and the root start= names, not found | 3 | [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) |
| [E-18](#e-18) | medium | MIME | A part of a disposition type the reader does not know was lost: neither the body nor an attachment | 1 | [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) |
| [E-19](#e-19) | low | MIME | A text marked inline with a file name was taken for an attachment: the message had no body | 1 | [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) |
| [E-20](#e-20) | low | MIME | A Content-ID was written whether it was a msg-id or not: no @, a space, a non-ASCII character as "?" | 3 | [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) |
| [E-21](#e-21) | low | MIME | A multipart/related was written without its type parameter | 1 | [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) |
| [E-22](#e-22) | low | answers | The subject of a reply to a list's post had two "Re: ": "Re: [dev] Re: Hello" | 2 | [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) |
| [E-23](#e-23) | low | answers | White space inside the angle brackets of List-Post lost the list: the reply went to the sender | 2 | [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) |
| [E-24](#e-24) | low | answers | List-Post was read for the first mailto anywhere in it: in a comment, after what RFC 2369 says to ignore | 3 | [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) |
| [E-25](#e-25) | low | message format | The older builder wrote List-Post's mailto URL with the address as it is: "?", "#", "%", "/" not percent-encoded | 4 | [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) |
| [E-26](#e-26) | low | MIME | A text of a subtype the reader does not know was an attachment: a text/markdown mail had no body | 3 | [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) |
| [E-27](#e-27) | low | MIME | A message part of a subtype the reader does not know was lost: neither the text nor an attachment | 3 | [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) |
| [E-28](#e-28) | low | MIME | An attached message with UTF-8 in its header was written message/rfc822, not message/global | 3 | [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) |
| [E-29](#e-29) | low | MIME | An attached message with a line over 998 octets or a NUL was written 7bit or 8bit, not binary | 3 | [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) |
| [E-30](#e-30) | low | message format | `MimeMessageBuilder.Recipients` named one of two recipients whose local-parts differed in case alone | 1 | [Vanaheimr/Hermod#377](https://github.com/Vanaheimr/Hermod/pull/377) |
| [E-31](#e-31) | low | message format | An address whose quoted local-part holds a "<" or a ">" was not read: `"a<b"@victim.example` was no address at all | 6 | [Vanaheimr/Hermod#392](https://github.com/Vanaheimr/Hermod/pull/392) |
| [E-32](#e-32) | low | message format | A field `EMail.Parse` read folded onto short lines was written back by `ToText` as one line - a References, a Subject in encoded words, a To of 1500 characters | 3 | [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) |
| [E-33](#e-33) | low | message format | `EMail.Parse` and `ToText` kept one field of each name, in an order of their own: a second Received, Comments, Keywords or optional field was lost | 4 | [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) |
| [E-34](#e-34) | low | message format | Under the Turkish or the Azerbaijani culture `EMail.Parse` read no Message-ID - not even of "Message-ID:" as RFC 5322 writes it - and a field asked for by name, such as `importance` or `X-PRIORITY`, was not found in another case | 5 | [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) |
| [E-35](#e-35) | low | message format | `SimpleEMailAddress` took two local-parts that differ in case alone for one mailbox, and under the Turkish culture two domains that differ in case alone for two; equal addresses had different hash codes | 5 | [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) |
| [E-36](#e-36) | low | message format | `ListId` took two List-Id fields whose identifiers differ in case alone, or whose names outside the angle brackets differ, for two lists | 5 | [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) |
| [E-37](#e-37) | low | message format | The operators `<`, `<=`, `>` and `>=` of `SimpleEMailAddress` compared under the current culture: a mailbox was greater than itself with its domain in capitals, and the operators ordered two mailboxes otherwise than `CompareTo` | 5 | [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) |
| [E-38](#e-38) | medium | message format | RFC 2231 section numbers with a leading zero or a sign were read as sections: `filename*00="evil.exe"` took the place of `filename*0="report.pdf"`, `title*01` and `title*+1` were joined to `title*0` | 4 | [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) |
| [E-39](#e-39) | medium | message format | `MimeDate.TryParse` threw on a Date whose time or zone was written in digits of another script, and with it `MimeMessage.Parse` and `EMail.Parse` - the message could not be read at all | 5 | [Vanaheimr/Hermod#478](https://github.com/Vanaheimr/Hermod/pull/478) |
| [E-40](#e-40) | low | message format | A Content-ID that ended in a line feed passed for a msg-id, and `MimeAttachment` wrote the line feed into the header: `Content-ID: <logo@example.org` LF `>` | 3 | [Vanaheimr/Hermod#480](https://github.com/Vanaheimr/Hermod/pull/480) |
| [E-41](#e-41) | low | message format | `MailReplies.Addressing` compared mailboxes without the case of their local-parts: a reply to all went to one of `Smith@` and `smith@`, and a message from `Alice@example.org` was taken for one's own by `alice@example.org` - the reply went to whom it was sent to, not to Alice | 4 | [Vanaheimr/Hermod#487](https://github.com/Vanaheimr/Hermod/pull/487) |
| [E-42](#e-42) | low | message format | A display name in quotes lost what it held in parentheses, as if it were a comment: `"Smith (Sales)" <smith@example.org>` was named Smith, `"(none)"` named nobody - in `MimeMessage`, in `EMail.Parse` and in the To of a reply | 4 | [Vanaheimr/Hermod#491](https://github.com/Vanaheimr/Hermod/pull/491) |
| [E-43](#e-43) | low | message format | The description of a List-Id kept the quotes of its words when it had more than one: `Sales "EU"` was `Sales "EU"`, `"Sales" "EU"` was `Sales" "EU` | 4 | [Vanaheimr/Hermod#497](https://github.com/Vanaheimr/Hermod/pull/497) |
| [E-44](#e-44) | low | answers | An answer to a list whose List-Post has a percent-encoded domain goes to the author, not to the list | 2 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [E-45](#e-45) | low | answers | In an answer, a mailbox in U-labels and the same one in A-labels are two: one's own address is answered to | 3 | [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) |
| [E-46](#e-46) | medium | message format | A Subject or a display name that looks like an encoded word is written as it is, and read as another text | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-47](#e-47) | low | message format | Two spaces, or one at the end, where a line of the Subject is folded make a line of white space alone | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-48](#e-48) | low | message format | An address whose local-part has a dot at its begin or end, or two in a row, or whose domain has an empty label, is written as it is | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-49](#e-49) | medium | message format | A quotation mark or `\(` in a comment of an address list swallows the next mailbox | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-50](#e-50) | low | message format | The name in a comment, "joe@example.org (Joe)", loses its quotation marks and is cut at a quoted-pair; parentheses in a quoted local-part are taken for one | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-51](#e-51) | medium | answers | A message whose Message-ID, or an id in References, is no msg-id cannot be answered: the builder throws | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-52](#e-52) | low | message format | A Date with a zone of more than 14 hours is no date | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-53](#e-53) | medium | message format | A multipart that holds an attached 8-bit or binary message has no Content-Transfer-Encoding, and so says it is 7bit | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-54](#e-54) | low | message format | A message with ISO-8859-1 in its header is attached as message/global | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-55](#e-55) | medium | message format | EMail.Parse throws for a message whose From names no mailbox, as an empty group does | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-56](#e-56) | medium | message format | EMail loses the last part of a multipart that is not closed, an inner one too | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-57](#e-57) | medium | message format | EMail reads what comes after the closing delimiter of a multipart as further parts | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-58](#e-58) | low | message format | A part of a multipart/digest without a Content-Type is text/plain for EMail | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-59](#e-59) | medium | message format | A Content-Description is written raw: in UTF-8, and with a line break that begins a field of its own | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-60](#e-60) | medium | message format | The second text of a multipart/mixed is neither in the body nor among the attachments | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-61](#e-61) | medium | message format | The file name of an attachment keeps the directories it names: "../../etc/passwd" | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-62](#e-62) | medium | message format | A message that was read is written back with other parts: fields are missing, folded lines are unfolded, and its signature is broken | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-63](#e-63) | medium | message format | One line without a colon in a header section, and the message has no header field and no body | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-64](#e-64) | **high** | message format | Resent-Bcc is in the message that is sent, for every recipient to read | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-65](#e-65) | **high** | message format | A field set by its name in another case is written twice, and "bcc" is sent to everybody | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-66](#e-66) | low | message format | A builder whose Date is null makes a message without one | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-67](#e-67) | **high** | message format | The value of a header field is written as it is: a line break in it is another field | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-68](#e-68) | low | message format | In-Reply-To and References name what is no msg-id | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-69](#e-69) | medium | message format | A multipart with an 8bit or a binary part says 7bit | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-70](#e-70) | medium | message format | An attached message/rfc822 is encoded in base64 | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-71](#e-71) | medium | message format | A Message-ID with a comment or white space around it is none, and an answer names no message | 8 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-72](#e-72) | low | message format | A Sender that is the author is written all the same | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-73](#e-73) | medium | message format | A comment with a quotation mark or a semicolon hides the charset, the boundary or the name of a file | 9 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-74](#e-74) | medium | message format | A text in UTF-16 is read in the wrong byte order, or with its byte order mark | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-75](#e-75) | medium | message format | `EMailAddress.Parse` takes quotation marks, comments and encoded words for the name, and fails at an angle bracket in it | 10 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-76](#e-76) | medium | message format | A list of addresses is cut at every comma and semicolon, also in a quoted name | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-77](#e-77) | low | message format | A comment hides the importance of a message | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-78](#e-78) | low | message format | `MailContentType.TryParse` loses the protocol and the micalg of a multipart | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-79](#e-79) | medium | message format | Of several To, Cc or Bcc fields the last one counts: the recipients of the others get no mail | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-80](#e-80) | medium | message format | EMail.From is the last of two From fields, where the header, MimeMessage and DMARC have the first | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-81](#e-81) | medium | message format | A file that is attached without a type is text/plain in UTF-8, also a PDF | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-82](#e-82) | medium | message format | A media type the library does not know is written as "unknown" | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-83](#e-83) | medium | message format | A message without a To or without a Subject cannot be built | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-84](#e-84) | **high** | message format | A message of multiparts in each other ends the process, on a server with EnableAutoMdn by mail from anybody | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-85](#e-85) | medium | message format | A Date of opening parentheses takes a time that grows with the square of their number | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-86](#e-86) | medium | message format | A line of white space in a folded field ends the header section | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [E-87](#e-87) | low | message format | A date without the white space the obsolete syntax leaves out is none, or has no time | 5 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-88](#e-88) | low | message format | White space behind an obsolete route is part of the address | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-89](#e-89) | low | message format | A section of a parameter without the first one takes the plain parameter away | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-90](#e-90) | low | message format | A comment between two words of a display name joins them | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-91](#e-91) | medium | message format | MimeAttachment writes a message/rfc822 in base64 | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-92](#e-92) | low | message format | The comma behind a mailbox makes a line with an encoded word 77 characters long | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-93](#e-93) | low | message format | Registered names of charsets that can be read are not known | 6 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-94](#e-94) | low | message format | An encoded word in base64 whose pad bits are not zero is shown as it is written | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-95](#e-95) | low | message format | Message ids that are equal have different hash codes | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [E-96](#e-96) | medium | MIME | A boundary that looks like an encoded word is decoded, and the parts are not found | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [E-97](#e-97) | low | message format | The subject of a reply takes time with the square of the length | 2 | [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) |
| [E-98](#e-98) | medium | message format | The name of a header field is not checked | 6 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [E-99](#e-99) | low | message format | A Message-ID of the application need not be one | 3 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [E-100](#e-100) | low | MIME | An emoji that is not encoded becomes two replacement characters | 3 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [I-5](#i-5) | low | DMARC reader | A date_range outside years 1 to 9999 threw `ArgumentOutOfRangeException` | 2 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [I-6](#i-6) | low | DSN | A next hop's status code with leading zeros went into the DSN as it was | 3 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [I-7](#i-7) | low | TLS-RPT ingest | The preamble of the multipart was read as a report part | 1 | [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) |
| [I-8](#i-8) | low | DSN | A next hop's status code with a digit of another script went into the DSN as it was | 4 | [Vanaheimr/Hermod#478](https://github.com/Vanaheimr/Hermod/pull/478) |
| [I-9](#i-9) | **high** | incoming reports | A TLS report without a valid DKIM signature of its reporter is taken in | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [I-10](#i-10) | low | incoming reports | `mx-host` as one string, as in the example of RFC 8460, is not read | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [I-11](#i-11) | low | incoming reports | A TLS report with a comment behind its transfer encoding, or a boundary in two sections, is none | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [I-12](#i-12) | low | incoming reports | A TLS report with a count as 5326.0, or with a byte order mark, is none | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [I-13](#i-13) | low | incoming reports | A report whose counts add up to more than 2^63 has failed, after it was read and stored | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [I-14](#i-14) | low | TLS-RPT | A gzipped report in binary is not read | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [K-6](#k-6) | low | MDN | `Build` addressed the receipt to the first of several requesters only | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-7](#k-7) | low | MDN | `GoesElsewhere` compared the local-part without case and saw nothing to confirm without a Return-Path, with a null one, or with several requesters | 4 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-8](#k-8) | low | MDN | `CreateReadReceipt` defaulted to automatic-action/MDN-sent-automatically | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-9](#k-9) | low | MDN | The delivering server wrote no Original-Recipient header field from ORCPT | 1 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272), [#274](https://github.com/Vanaheimr/Hermod/pull/274) |
| [K-10](#k-10) | low | MDN | The returned header lost all but the first of repeated fields and the white space of folded ones | 2 | [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) |
| [K-11](#k-11) | low | MDN | A recipient named twice was sent two MDNs | 1 | [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) |
| [K-12](#k-12) | **high** | MDN | The subject of the message went into the header of the read receipt as it was decoded: an encoded word with CR LF made a header field of its own - a Bcc, a Disposition-Notification-To, whatever the sender wrote - also in the MDNs the server sends on its own | 5 | [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) |
| [K-13](#k-13) | medium | MDN | A subject in encoded words went into the header of the read receipt as 8-bit text - "Read receipt: Grüße" - where the message had a header in US-ASCII | 3 | [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) |
| [K-14](#k-14) | low | MDN | The read receipt was dated with the obsolete zone "GMT" | 2 | [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) |
| [K-15](#k-15) | low | MDN | A Disposition-Notification-To folded onto short lines became one To: line of about 1500 characters in the read receipt - also in the MDNs the server sends on its own | 2 | [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) |
| [K-16](#k-16) | low | MDN | Under the Turkish or the Azerbaijani culture a request written `DISPOSITION-NOTIFICATION-TO:` had no read receipt, and the receipt for a `message-id:` field had no Original-Message-ID - also in the MDNs the server sends on its own | 4 | [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) |
| [K-17](#k-17) | low | MDN | A recipient whose local-part in quotes holds an "@" - `"a@b"@hermod.test` - got no MDN from the server, and every recipient after it none either | 3 | [Vanaheimr/Hermod#496](https://github.com/Vanaheimr/Hermod/pull/496) |
| [K-18](#k-18) | medium | read receipts | No read receipt can be made for a message whose Message-ID is no msg-id: the builder throws | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-19](#k-19) | low | read receipts | DispositionNotification.RequestedBy has the reader asked for a receipt for a read receipt | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-20](#k-20) | low | read receipts | A request with a required Disposition-Notification-Options parameter is answered, though none is understood | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-21](#k-21) | medium | read receipts | The name of the reader is written raw into the From of a read receipt: a comma makes two mailboxes of it, and a name that is not US-ASCII a header that is not | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-22](#k-22) | medium | read receipts | A read receipt with UTF-8 in one of its parts has no Content-Transfer-Encoding, and so says it is 7bit | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-23](#k-23) | low | read receipts | The receipt of an internationalized reader, or on an internationalized message, has the media types and the address type of a US-ASCII one | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-24](#k-24) | medium | MDN | A name of the reading program with a line break in it adds fields to the read receipt | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [K-25](#k-25) | low | MDN | The Original-Recipient field of an internationalized message has escapes in it | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [K-26](#k-26) | low | MDN | A receipt leaves out an Original-Recipient that is in UTF-8 | 2 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [K-27](#k-27) | low | REQUIRETLS | The receipt the server writes goes without the REQUIRETLS of its message | 1 | [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) |
| [G-4](#g-4) | low | PGP/MIME | A broken signature part threw out of `VerifyPgpSignature` | 2 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [G-5](#g-5) | low | PGP/MIME | `PgpMime.Signed` took a signed part with trailing white space | 1 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [G-6](#g-6) | low | PGP/MIME | micalg `pgp-sha3_256` instead of `pgp-sha3-256` | 2 | [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) |
| [G-7](#g-7) | medium | PGP/MIME | A signature or a ciphertext in quoted-printable or base64 is not decoded | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-8](#g-8) | **high** | PGP/MIME | A signature of a revoked or an expired key, or one that has expired, is reported as valid | 10 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-9](#g-9) | medium | PGP/MIME | Of several signatures only the first is looked at, a marker packet hides the signature, and a message a passphrase opens as well cannot be opened | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-10](#g-10) | **high** | PGP/MIME | Mail is encrypted to a revoked or an expired key, and signed with a key that only certifies | 5 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-11](#g-11) | medium | PGP/MIME | Signatures in MD5, SHA-1 and RIPEMD-160 are made, and are valid | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-12](#g-12) | medium | PGP/MIME | A signing subkey is believed without the signature it has to make on its primary key | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-13](#g-13) | medium | PGP/MIME | RSA keys of 1024 bits, DSA and Elgamal keys sign, verify and encrypt | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-14](#g-14) | low | PGP/MIME | A signature with a critical subpacket, or a critical notation, nobody knows is valid | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-15](#g-15) | medium | PGP/MIME | A message is encrypted and compressed as the builder says, whatever the keys of the recipients ask for | 11 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-16](#g-16) | medium | PGP/MIME | A decrypted 8-bit text is read as UTF-8, whatever charset it names | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-17](#g-17) | low | PGP/MIME | A message whose recipient is not named is not decrypted | 1 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-18](#g-18) | medium | PGP/MIME | A wrong CRC24 in the armor makes a signature none, and a key unreadable | 6 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-19](#g-19) | low | PGP/MIME | A Padding packet or an unknown one before a signature hides it, and inside an encryption the message | 8 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-20](#g-20) | medium | PGP/MIME | A signature that cannot be read hides the one that holds | 3 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-21](#g-21) | medium | PGP/MIME | A session key of version 6, or a passphrase of an unknown one, makes a message unreadable for the other recipients | 2 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-22](#g-22) | low | PGP/MIME | A packet that is not understood behind a key takes it away, and all keys behind it | 4 | [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) |
| [G-23](#g-23) | medium | PGP/MIME | A message signed with S/MIME has an invalid OpenPGP signature, and one encrypted otherwise is encrypted with OpenPGP | 3 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [G-24](#g-24) | medium | PGP/MIME | A signature of any type counts as the signature of a message | 8 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |
| [G-25](#g-25) | low | PGP/MIME | A signature does not say the fingerprint of its key | 1 | [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) |

The 1865 tests for these are part of the merge gate now; the observations the first
round noted without a test are [accounted for](#observations-without-a-test-yet).

---

## Server

### S-1
**Closed** in [Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95) (`edcb81f3`).
**SMTP smuggling: bare LF and bare CR were accepted as line terminators.**

RFC 5321 §2.3.8: *"Conforming implementations MUST NOT recognize or generate any
other character or character sequence as a line terminator."*

`SMTPSession.ReadLineAsync` (`SMTPSession.cs:1156`) is `StreamReader.ReadLineAsync`,
which ends a line at CR, LF or CRLF alike. `HandleDataAsync` (`:647`) therefore
ends the message at `<LF>.<LF>`, `<CR>.<CR>` and four other mixed forms, and
reads what follows as commands. All six variants deliver a second, smuggled
message with an arbitrary `MAIL FROM` (CVE-2023-51764/-51765/-51766 class, SEC
Consult 2023). An outbound MTA that forwards bare LFs as data — Postfix before
its smuggling fix did — lets any of its authenticated users inject mail into
Hermod "from" any address that MTA is authorised for under SPF.

Fix: read lines byte-wise, terminate on CRLF only; reject (or at least never
treat as terminator) a bare CR or LF, as Postfix (`smtpd_forbid_bare_newline`)
and Exim now do.

Tests: `LineTerminatorTests` — six `Smuggling: …` cases, `A_bare_LF_does_not_terminate_a_command`,
`A_bare_CR_does_not_terminate_a_command`.

Fixed: `SMTPLineReader` ends lines at CR LF only. A bare CR/LF in a command
is `500 5.5.2`; in content it rejects the message with `550 5.5.2` after the end
of data, or is normalized to CR LF with `SMTPServerConfig.RejectBareLineEndings = false`.

### S-2
**Closed** in [Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95) (`edcb81f3`).
**A rejected BDAT did not consume its chunk.**

RFC 3030 §2: *"If a failure occurs after a BDAT command is received, the
receiver-SMTP MUST accept and discard the associated message data before
sending the appropriate 5XX or 4XX code."*

`HandleBdatAsync` (`SMTPSession.cs:714`, `:737`) returns 503 (no recipient) or
552 (too large) *before* reading the announced octets. The chunk is then parsed
as commands: `BDAT 12 LAST` + `NOOP\r\nNOOP\r\n` yields `503, 250, 250`. With
pipelining that is command injection by anyone who can make a BDAT fail.

Tests: `ChunkingTests.A_rejected_bdat_still_consumes_its_chunk`,
`ChunkingTests.An_oversized_bdat_still_consumes_its_chunk`.

Fixed: every refusal with a known chunk size reads and discards the chunk first.

### S-3
**Closed** in [Vanaheimr/Hermod#111](https://github.com/Vanaheimr/Hermod/pull/111) (`26e540bb`).
**DATA after BDAT in the same transaction was accepted.** RFC 3030 §2: *"If a DATA
statement is issued after a BDAT for the current transaction, a 503 'Bad sequence
of commands' MUST be issued."* `HandleDataAsync` (`:616`) does not look at
`_inBdatSequence`. Test: `ChunkingTests.Data_after_bdat_in_the_same_transaction_is_503`.

Checking the fix showed what the old behaviour did with the message: DATA took
a body of its own, that body alone was delivered, and the BDAT chunks already
received were dropped with the transaction. Fixed: DATA is 503 while a BDAT
sequence is open; the chunks stay, and BDAT … LAST still completes.

### S-4
**Closed** in [Vanaheimr/Hermod#113](https://github.com/Vanaheimr/Hermod/pull/113) (`7988e6c6`).
**Replies without enhanced status codes.** RFC 2034 §4: once
`ENHANCEDSTATUSCODES` is advertised, *"the text part of all 2xx, 4xx, and 5xx SMTP
responses other than the initial greeting and any response to HELO or EHLO are
prefaced with a status code"*. Missing on `250 OK` (NOOP `:241`, RSET `:1123`),
`252 Cannot verify user` (`:249`), `500 Unrecognized command` (`:254`), `221 … closing
connection` (`:1144`), and on the 503s "Say HELO first" (`:310`, `:487`), "TLS already
active", "Already authenticated". Tests: `EnhancedStatusCodeTests` — five cases.

Fixing it turned up four more: the 220 to STARTTLS, the 454 without a
certificate, the 501 to AUTH without a mechanism and the 501 to a cancelled AUTH.
All 13 carry a code now (2.0.0, 5.5.1, 5.5.4, 4.7.0, 5.7.0 by RFC 3463 class);
`EnhancedStatusCodeTests` gained the two AUTH cases that need no TLS.

### S-5
**Closed** in [Vanaheimr/Hermod#98](https://github.com/Vanaheimr/Hermod/pull/98) (`0887e06e`).
**AUTH failures carried the reply code twice.** The auth handlers return
`ErrorCode: "535 5.7.8 …"` (`PlainAuthHandler.cs:54`, `LoginAuthHandler.cs:75`,
`ScramSha256AuthHandler.cs:56`, …, `SmtpAuthManager.cs` for `504 5.5.4`), and
`SMTPSession.HandleAuthResultAsync` (`:386`) / `HandleAuthAsync` (`:347`) prepend the
code again: `535 535 5.7.8 Authentication failed`, `504 504 5.5.4 Unrecognized
authentication type`. The reply is still parseable, but the enhanced code is no
longer where RFC 2034 puts it, so clients report "no enhanced code".
Tests: `AuthTests.Wrong_password_is_535`, `EnhancedStatusCodeTests` "unknown AUTH mechanism (504)".

Fixed: the session takes the reply code from the handler's text when it begins
with one (`SendAuthRefusalAsync`), so `503 5.5.1 AUTH not started` is a 503 now as well.

### S-6
**Closed** in [Vanaheimr/Hermod#101](https://github.com/Vanaheimr/Hermod/pull/101) (`a08ac031`).
**Unknown or malformed MAIL/RCPT parameters were silently accepted.** RFC 5321
§4.1.1.11: *"If the server SMTP does not recognize or cannot implement one or more
of the parameters associated with a particular MAIL FROM or RCPT TO command, it
will return code 555."* `HandleMailFromAsync` (`:497`) and `HandleRcptToAsync`
(`:548`) pick out the parameters they know and ignore the rest, including
malformed values of known ones: `X-NO-SUCH-PARAM=1`, `BODY=9BITMIME` (RFC 6152 §2),
`SIZE=huge` (RFC 1870 §3), `RET=BODY` (RFC 3461 §4.3), and `NOTIFY=NEVER,SUCCESS`
(RFC 3461 §4.1: *"the NEVER keyword MUST appear by itself"*). Tests: six, in
`CommandSyntaxTests`, `InternationalizationTests`, `SizeExtensionTests`, `DsnParameterTests`.

Fixed: `ESMTPParameters` checks every MAIL/RCPT parameter against what is
advertised — unknown ones, and any after HELO, are 555; invalid values 501. A
parameter repeated with the same value is tolerated, because CPython's smtplib
sends `SMTPUTF8 SMTPUTF8`; the interop lane caught that before the fix went in.

### S-7
**Closed** in [Vanaheimr/Hermod#109](https://github.com/Vanaheimr/Hermod/pull/109) (`cec28b42`).
**`SIZE=` above the limit was not refused at MAIL.** RFC 1870 §6.1: *"If the
indicated size is larger than the server's fixed maximum message size, the server
responds with code 552."* The declared size is never read; the message is
transferred in full and only then refused. Test: `SizeExtensionTests.A_declared_size_above_the_limit_is_rejected_at_mail_with_552`.

Fixed: the declared size is compared at MAIL; a 20-digit value beyond UInt64
counts as larger than any limit.

### S-8
**Closed** in [Vanaheimr/Hermod#114](https://github.com/Vanaheimr/Hermod/pull/114) (`a4e083d3`).
**Argument syntax was not checked.** `EHLO` and `HELO` without a domain are
answered 250 (RFC 5321 §4.1.1.1 grammar → 501; `:260`, `:268`). `DATA please`
starts a DATA phase (§4.1.1.4: `data = "DATA" CRLF`). `STARTTLS now` starts TLS
(RFC 3207 §4: *"501 Syntax error (no parameters allowed)"*). Tests: four.

Fixed in one place next to the command parser: a command that breaks its
argument rule is 501 and not executed. `RSET now` had the same gap (§4.1.1.5) and
is covered too, with a fifth test, `CommandSyntaxTests.Rset_with_an_argument_is_rejected_with_501`.
QUIT with an argument (§4.1.1.10 allows none) still ends the session, as in Postfix: refusing it
would only keep a connection open that both sides are done with.

### S-9
**Closed** in [Vanaheimr/Hermod#115](https://github.com/Vanaheimr/Hermod/pull/115) (`c8684647`).
**A second MAIL inside a transaction restarted it.** RFC 5321 §4.1.4 forbids the
client to send it; §4.3.2 lists 503 as the server's answer. `HandleMailFromAsync`
(`:526`) clears the recipients and answers 250. Test:
`TransactionStateTests.A_second_mail_inside_a_transaction_is_503`.

Fixed: `503 5.5.1 Nested MAIL command`, as in Postfix; the open transaction keeps
its sender and recipients. Hermod's own clients send one message per session.

### S-10
**Closed** in [Vanaheimr/Hermod#116](https://github.com/Vanaheimr/Hermod/pull/116) (`7301f097`).
**`RCPT TO:<Postmaster>` was refused.** RFC 5321 §4.5.1: *"the special case of
'RCPT TO:<Postmaster>' (with no domain specification), MUST be supported."*
`ExtractDomain` (`:1103`) yields `""`, which is not a local domain, so the
recipient is treated as relay and refused with 550. Test:
`RelayAndPostmasterTests.Postmaster_without_a_domain_is_accepted`.

Fixed: domainless `Postmaster`, in any case, is `postmaster@<Hostname>` and
delivered locally whatever the relay rules; with the domain filled in, the MDN
generator, which parses each recipient as an address, sees an ordinary one.

### S-11
**Closed** in [Vanaheimr/Hermod#99](https://github.com/Vanaheimr/Hermod/pull/99) (`e835211c`).
**SMTPUTF8 envelope addresses were decoded as Latin-1.** The session reader is
Latin-1 (`:52`), deliberately, so that DATA/BDAT octets survive — and the message
body is re-decoded as UTF-8 (`:698`). The envelope is not: `jöran@bücher.example`
reaches storage, the relay queue and the `Received:` header as
`jÃ¶ran@bÃ¼cher.example`. RFC 6531 §3.3 makes the addresses UTF-8. Reproduced with
CPython's `smtplib` as well. Tests: `InternationalizationTests.Utf8_addresses_with_the_smtputf8_parameter_are_accepted`,
`PythonSmtplibTests.Smtplib_smtputf8_delivery`.

Fixed: every command line is decoded as UTF-8 before it is parsed; octets that are
not UTF-8 make it an invalid command (`500 5.5.2`). S-12 is untouched.

### S-12
**Closed** in [Vanaheimr/Hermod#122](https://github.com/Vanaheimr/Hermod/pull/122) (`5fc362d8`).
**Non-ASCII addresses were accepted without the SMTPUTF8 parameter.** RFC 6531 §3.5:
550 for MAIL, 553 for RCPT. Tests: two in `InternationalizationTests`.

Fixed: `550 5.6.7` / `553 5.6.7` (RFC 6533: "Non-ASCII addresses not permitted for
that sender/recipient"); the parameter counts per transaction. Clients with such
addresses send it already - smtplib on its own, Hermod's submission client too.

### S-13
**Closed** in [Vanaheimr/Hermod#123](https://github.com/Vanaheimr/Hermod/pull/123) (`96a8048d`).
**`RequireStartTls` gated only MAIL.** RFC 3207 §4: the server *"SHOULD return the
reply code: 530 Must issue a STARTTLS command first to every command other than
NOOP, EHLO, STARTTLS, or QUIT."* AUTH (SCRAM is offered in cleartext), VRFY and
RSET are answered normally. Tests: three cases in `RequireStartTlsTests`.

Fixed as RFC 3207 has it - HELO and unknown commands are 530 too - and EHLO no
longer advertises AUTH before TLS when TLS is required, like Postfix's
`smtpd_tls_auth_only`.

### S-14
**Closed** in [Vanaheimr/Hermod#100](https://github.com/Vanaheimr/Hermod/pull/100) (`0044ecf7`).
**REQUIRETLS and DSN parameters were dropped when a message was queued for relay.**
`ProcessReceivedMessageAsync` (`:967`) builds the `QueuedMail` with `Priority` but
without `RequireTls`, `EnvId`, `Ret` or `Notify`, although the session parsed all
of them. RFC 8689 §5 requires the REQUIRETLS tag to travel with the message
(the README claims it is "propagated to enforced outbound delivery"); RFC 3461
§5.2.1: ENVID, RET and NOTIFY *"MUST also appear"* on the relayed MAIL/RCPT.
Note that `QueuedMail.Notify` is per message, while NOTIFY and ORCPT are per
recipient. Tests: `StartTlsTests.Requiretls_is_carried_onto_the_relay_queue`,
`AuthTests.Dsn_parameters_are_carried_onto_the_relay_queue`.

Fixed: the queue entry keeps `RequireTls`, `EnvId`, `Ret` and, new,
`RecipientDsns` — NOTIFY and ORCPT per recipient — and `SMTPOutboundClient` writes
each relayed RCPT with its own NOTIFY (`NEVER` included) and its received ORCPT.
The relay client had also been rewriting every ORCPT from the recipient address and
applying one NOTIFY to all recipients; that is fixed with it. Still open: an absent
RET is relayed as `RET=FULL` (RFC 3461 leaves the absent case to the server).

### S-15
**Closed** in [Vanaheimr/Hermod#117](https://github.com/Vanaheimr/Hermod/pull/117) (`1b9a9a95`).
**AUTH was accepted during a mail transaction.** RFC 4954 §4: *"An AUTH command
issued during a mail transaction MUST be rejected with a 503 reply."* Test:
`AuthTests.Auth_during_a_transaction_is_503`. Guard:
`AuthTests.Auth_after_a_transaction_was_reset_is_accepted`.

It mattered beyond the reply code: completed, the AUTH let the later RCPTs run
under another identity than the MAIL, so a recipient just refused as relay would
be accepted into the same transaction. Fixed: 503 and no exchange started.

From the fix of [S-76](#s-76) to the end of round 108 the test gave no result: the server answered its MAIL
with 530, the transaction it took for granted was not there, and a failed `Assume.That` is counted nowhere.
It has a server of its own now that takes MAIL before AUTH, and asserts that the transaction is there.

### S-16
**Closed** in [Vanaheimr/Hermod#110](https://github.com/Vanaheimr/Hermod/pull/110) (`15ac9f6c`).
**Undecodable base64 in an AUTH response was 535.** RFC 4954 §4: *"If the server
cannot [BASE64] decode any client response, it MUST reject the AUTH command with
a 501 reply (and an enhanced status code of 5.5.2)."* Test:
`AuthTests.An_undecodable_response_is_501_5_5_2`.

Fixed in all four handlers (PLAIN, LOGIN, SCRAM-SHA-256, EXTERNAL — the last had
ignored decode errors). Only the client response itself counts: a malformed
proof inside a well-encoded SCRAM message stays 535, and RFC 4954 §4's `=` is the
empty response, so `AUTH EXTERNAL =` keeps working.

### S-17
**Closed** in [Vanaheimr/Hermod#105](https://github.com/Vanaheimr/Hermod/pull/105) (`5dc976fa`), a fix made outside this suite's own round of PRs.
**RSET discarded the authentication** (`HandleRsetAsync`, `:1122`,
`_authManager.Reset()`). No RFC sentence says RSET keeps it — but RFC 5321
§4.1.1.5 scopes RSET to the transaction, and RFC 4954 §4 says that after a
successful AUTH *"no more AUTH commands may be issued in the same session"*. A
client that RSETs (most do, between messages) is left unauthenticated with no
legitimate way back; its next relay RCPT gets 550. Postfix, Exim and Dovecot
keep the authentication. Test: `AuthTests.Rset_keeps_the_authentication`.

### S-18
**Closed** in [Vanaheimr/Hermod#125](https://github.com/Vanaheimr/Hermod/pull/125) (`e2373666`).
**The server listened on IPv4 `Any` only** (`SMTPServer.cs:145`ff): every port is a
`TcpListener(IPAddress.Any, port)`. There is no way to listen on loopback only, on one
address of a multi-homed host, or on IPv6 - an MX reachable only over IPv6, or
reachable over both (RFC 5321 §5.1 and RFC 3974 assume an MX answers on the
addresses its name has), is out of reach. Nor can a caller learn the port the system
chose for port 0, which is why the suite's fixture probes for free ports itself.
Fixed: `SMTPServerConfig.ListenAddresses` (default IPv4 `Any`), IPv6 listeners IPv6
only, and `MtaEndPoints` / `SubmissionEndPoints` / `ImplicitTlsEndPoints` with the
ports actually bound. The fixture now runs on port 0 and asks; its free-port probe
and retry loop are gone. Tests: `ListenAddressTests`, IPv4 and IPv6 loopback
together, and a loopback server reporting its ports.

### S-19
**Closed** in [Vanaheimr/Hermod#124](https://github.com/Vanaheimr/Hermod/pull/124) (`9de11710`).
**An idle session was closed without a word** (`SMTPSession.ReadLineAsync`,
`:1420`ff: the timeout ends the read, the session loop ends, the socket closes). Not
a violation - RFC 5321 §3.8 allows closing after the §4.5.3.2 timeout - but a
`421 4.4.2 ... timeout` first, as Postfix sends and as §3.8 has it for a server that
must end the session, tells the client that the server gave up rather than that the
network broke. Test: `SessionTimeoutTests.An_idle_session_is_closed_with_421`; a
second test guards that a client that keeps talking is not cut off.

Fixed: `421 4.4.2 <host> Error: timeout exceeded`, also for a timeout in the middle
of DATA or a BDAT chunk - which until then reset the transaction and waited a
second timeout for a command.

The ninth round's SASL tests: `ScramTests` run SCRAM-SHA-256 exchanges against the
submission port with the suite's own client half (`ScramSha256`), which can send another
GS2 header, another c=, a mandatory extension, an unescaped user name and a normalized
password; `ExternalAuthTests` present self-made client certificates in the STARTTLS
handshake. Covered without a finding: an authorization identity that is the user's own; an
ASCII password, normalized or not; an unlisted certificate, and none, authenticate nobody
with EXTERNAL.

### S-20
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **The server-final-message travelled in the 235 reply**
(`SMTPSession.cs:481` to `:484`, `ScramSha256AuthHandler.cs:194` to `:202`): the server's
"v=" ServerSignature is appended, base64, to "235 2.7.0 Authentication successful". RFC
4954 §4: "the SMTP protocol doesn't support the SASL feature of returning additional data
with a successful outcome"; RFC 4422 §3: "Where the mechanism specifies that the server is
to return additional data to the client with a successful outcome and this field is
unavailable or unused, the additional data is sent as a challenge whose response is empty.
After receiving this response, the server then indicates the successful outcome." A client
that keeps to it waits for a 334 it never gets, and cannot authenticate the server - the
half of SCRAM that RFC 5802 §5 has the client do (C-12 is Hermod's own client accepting
that). Test: `The_server_final_message_is_a_challenge`.
`AuthTests.Scram_sha_256_succeeds_with_mutual_authentication` takes either form and still
passes.

Fixed: the server-final-message is a 334, and 235 follows the empty response - an empty
line or "="; a response with data fails.

### S-21
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **The channel binding flag "y" was refused**
(`ScramSha256AuthHandler.cs:85`, `parts[0] != "n"`): RFC 5802 §6: a client that supports
channel binding and does not see the -PLUS mechanism "MUST NOT use an "n" gs2-cbind-flag"
- it sends "y" - and "If the flag is set to "y" and the server supports channel binding,
the server MUST fail authentication". Hermod offers no SCRAM-SHA-256-PLUS; such a client
is turned away with 535. Test:
`A_client_that_supports_channel_binding_is_authenticated_with_the_y_flag`.

Fixed: "y" is authenticated; "p=" is still refused.

### S-22
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **The c= attribute was not compared with the GS2 header**
(`ScramSha256AuthHandler.cs:166`: c= is taken into the AuthMessage as it came): RFC 5802
§6: "The server MUST always validate the client's "c=" field. The server does this by
constructing the value of the "c=" attribute and then checking that it matches the
client's c= attribute value." A client-first-message with "n,," and a c= of "y,," is
accepted - the check that tells a downgraded channel binding apart. Test:
`A_c_attribute_that_is_not_the_GS2_header_is_refused`.

Fixed: c= has to be the GS2 header of the client-first-message, authorization identity
included.

### S-23
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **A requested authorization identity was ignored**
(`ScramSha256AuthHandler.cs:85` to `:92`: the GS2 header is skipped): RFC 5802 §5.1, a:
"Upon the receipt of this value the server verifies its correctness according to the used
SASL protocol profile. Failed verification results in failed authentication exchange."
alice asking to act as bob ("n,a=bob,") is authenticated - as alice. PLAIN refuses the
same request (`AuthConfigurationTests.Acting_as_somebody_else_is_refused`). Test:
`Asking_to_act_as_another_user_is_refused`;
`Naming_oneself_as_the_authorization_identity_is_authenticated` is the guard.

Fixed: as with PLAIN, one may name oneself, and nobody else.

### S-24
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **"=2C" and "=3D" in the user name were not decoded**
(`ScramSha256AuthHandler.cs:97`, `:206`): the user is looked up as "a=3Db", not "a=b"; and
"n=a=b" finds the user "a=b". RFC 5802 §5.1, n: "The characters ',' or '=' in usernames
are sent as '=2C' and '=3D' respectively. If the server receives a username that contains
'=' not followed by either '2C' or '3D', then the server MUST fail the authentication."
Tests: `A_user_name_with_an_escaped_comma_or_equals_sign_is_authenticated` (two cases),
`A_user_name_with_an_unescaped_equals_sign_is_refused`.

Fixed: the saslname is decoded, "=2C" and "=3D" in either case, and any other "=" fails
the authentication.

### S-25
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **A mandatory extension did not fail the authentication**
(`ScramSha256AuthHandler.cs:206`: attributes the handler does not know are passed over):
RFC 5802 §5.1, m: "its presence in a client or a server message MUST cause authentication
failure when the attribute is parsed by the other end." Test:
`A_mandatory_extension_fails_the_authentication`.

Fixed: m= fails the authentication, in the client-first-message and in the
client-final-message.

### S-26
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **Passwords were not normalized before they were hashed**
(`ScramCredentialGenerator.cs:42`, `Encoding.UTF8.GetBytes(password)`): RFC 5802 §2.2:
SaltedPassword := Hi(Normalize(password), salt, i), "Normalize(str): Apply the SASLprep
profile [RFC4013] to the "str" string". A password set as "A" and a combining diaeresis is
stored as those code points; a client that normalizes, as the RFC has it, proves it knows
"Ä", and is refused. Test: `A_password_is_normalized_as_SASLprep_has_it`;
`An_ASCII_password_is_authenticated_normalized_or_not` is the guard.

Fixed: `SaslPrep` has RFC 4013 - mapping, NFKC, prohibited output, the bidirectional rules
-, and `ScramCredentialGenerator` and `FileUserStore`'s password check for PLAIN and LOGIN
normalize with it; a password SASLprep refuses is used as it is.

### S-27
**Closed** in [Vanaheimr/Hermod#285](https://github.com/Vanaheimr/Hermod/pull/285)
(`69b768a4`). **The TLS handshake never asked for a client certificate**
(`SMTPSession.cs:592`, `ClientCertificateRequired = false`): with it false, .NET's
SslStream sends no CertificateRequest, and a client sends a certificate only when asked
(RFC 8446 §4.3.2, §4.4.2; RFC 5246 §7.4.4, §7.4.6). So Hermod never has one: EXTERNAL,
which it offers once a client presented a certificate (`SmtpAuthManager.cs:71`) and lists
among its mechanisms, is never offered, and "AUTH EXTERNAL" is always 535. RFC 4422
Appendix A: EXTERNAL authenticates by "some external means" - here, the certificate whose
thumbprint is listed for an account (`FileUserStore`). Test:
`A_listed_client_certificate_authenticates_with_EXTERNAL`;
`An_unlisted_client_certificate_is_refused` and
`EXTERNAL_without_a_client_certificate_is_refused` are the guards.

Fixed: the handshake asks for a client certificate, and does not require one: a client
without it goes on without EXTERNAL.

### S-28
**Closed** in [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287)
(`cec3e841`). **There was no loop detection** (`SMTPSession.cs:1195`,
`ProcessReceivedMessageAsync`): nothing counts the Received fields of a message, or looks
at them at all; a message that has been through 150 hops is delivered, and relayed on. RFC
5321 §6.3: "Simple counting of the number of "Received:" header fields in a message has
proven to be an effective, although rarely optimal, method of detecting loops in mail
systems. SMTP servers using this technique SHOULD use a large rejection threshold,
normally at least 100 Received entries. Whatever mechanisms are used, servers MUST contain
provisions for detecting and stopping trivial loops." Two servers that forward to each
other - an alias, a smart host or an MX pointing back - pass the message back and forth
until it outgrows the size limit, a copy queued at every turn. RFC 3463 §3.5 has X.4.6,
"Routing loop detected", for the refusal. Tests:
`A_message_with_150_Received_fields_is_refused`,
`A_message_with_150_Received_fields_is_not_relayed`;
`A_message_with_50_Received_fields_is_delivered_and_relayed` is the guard.

Fixed: a message with more Received fields than `SMTPServerConfig.MaxReceivedFields`, 100
by default, is refused at the end of data with 554 5.4.6, neither stored nor queued.

### S-29
**Closed** in [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287)
(`cec3e841`). **There was no Return-Path at final delivery** (`SMTPSession.cs:1435`): the
message goes to the storage with this hop's trace fields on top and nothing above them;
the envelope sender reaches the storage as an argument only, and `FileMailStorage` writes
it as `X-Envelope-From` (`MailStorage/FileMailStorage.cs:47`). RFC 5321 §4.4: "When the
delivery SMTP server makes the "final delivery" of a message, it inserts a return-path
line at the beginning of the mail data. This use of return-path is required; mail systems
MUST support it." A Return-Path the client wrote into the message stays, and is the only
one the mailbox has: what reads it - a mail program answering with an MDN (RFC 8098 §2.1:
"Confirmation from the user MUST be obtained (or no MDN sent) if there is no Return-Path
header field"), a filter, a forwarder - takes the sender's word for where errors go. §4.4:
"exactly one return path SHOULD be present when the message is delivered", and "SMTP
servers making final delivery MAY remove Return-path header fields before adding their
own". Tests: `A_delivered_message_begins_with_the_Return_Path`,
`A_delivered_bounce_begins_with_an_empty_Return_Path`,
`A_Return_Path_in_the_message_is_not_the_one_delivered`,
`A_copy_with_an_Original_Recipient_begins_with_the_Return_Path`;
`A_relayed_message_gets_no_Return_Path` is the guard.

Fixed: every stored copy begins with "Return-Path: <reverse-path>" - "<>" for a bounce -
above its Original-Recipient and this hop's trace; the Return-Path fields the message came
with are removed; a relayed message gets none and keeps its own.

### S-30
**Closed** in [Vanaheimr/Hermod#287](https://github.com/Vanaheimr/Hermod/pull/287)
(`cec3e841`). **The EHLO argument went into Received unchecked** (`SMTPSession.cs:343`,
`:1690`): `HandleEhloAsync` takes any text for the client's name, and the Received field
writes it as the From-domain, in front of the TCP-info in parentheses. "EHLO
client.example (mail.trusted.example [203.0.113.5])" gives "Received: from client.example
(mail.trusted.example [203.0.113.5]) (unknown [127.0.0.1])": a reader of the trace, or a
filter, takes the first TCP-info for the connection's - an address the client chose. RFC
5321 §4.4: Extended-Domain = Domain / ( Domain FWS "(" TCP-info ")" ) / ( address-literal
FWS "(" TCP-info ")" ), and TCP-info is "Information derived by server from TCP connection
not client EHLO". §4.1.1.1: ehlo = "EHLO" SP ( Domain / address-literal ) CRLF; §4.1.4:
"If the EHLO command is not acceptable to the SMTP server, 501, 500, 502, or 550 failure
replies MUST be returned as appropriate." A "by" in the argument starts a By-domain of the
client's, a ";" ends the clauses, and the date after it is the client's too. Test:
`The_Received_line_names_the_address_of_the_connection` (three claims);
`The_Received_line_takes_an_address_literal_from_EHLO` is the guard.

Fixed: HELO and EHLO take one token - a name, with the underscores and final dot of names
in the wild, or an address literal - and anything else is 501; a name that is no Domain is
not the From-domain: the connection's address is, the name a comment.

### S-31
**Closed** in [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288)
(`cca86d1c`). **A source route was taken as part of the mailbox** (`SMTPSession.cs:686`,
`:800`, `ExtractDomain` at `:1731`): the path is whatever stands between "<" and ">", and
its domain whatever follows the first "@". "RCPT TO:<@relay.example:alice@hermod.test>" is
a recipient at the domain "relay.example:alice@hermod.test" - not local, so a relay
request: refused without AUTH, queued for that domain with it. RFC 5321 §4.1.2: A-d-l,
"the so-called "source route", MUST BE accepted, SHOULD NOT be generated, and SHOULD be
ignored"; §4.1.1.3: "Receiving systems MUST recognize source route syntax but SHOULD strip
off the source route specification and utilize the domain name associated with the mailbox
as if the source route had not been provided". In MAIL the route stays in the envelope
sender, where bounces go and where SPF looks for the domain. Tests:
`A_source_route_before_a_local_mailbox_is_ignored` (one hop, two hops),
`A_source_route_in_the_reverse_path_is_ignored`,
`A_source_route_before_a_remote_mailbox_is_ignored_or_refused` - refusing it is allowed
(§3.3: "MAY decline to support the relaying they imply").

Fixed: `SmtpPath` recognizes the route and drops it, in MAIL and in RCPT; a route without
its ":" is 501.

### S-32
**Closed** in [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288)
(`cca86d1c`). **A quoted local part was cut at the wrong place** (`SMTPSession.cs:686`,
`:800`, `:1731`): the path ends at the first ">", the domain begins after the first "@".
RFC 5321 §4.1.2: Local-part = Dot-string / Quoted-string, and qtextSMTP: "within a quoted
string, any ASCII graphic or space is permitted without blackslash-quoting except
double-quote and the backslash itself" - "@" and ">" among them. `RCPT
TO:<"alice@home"@hermod.test>` is a recipient at `home"@hermod.test`, a relay request; in
`RCPT TO:<"a>b"@hermod.test>` the path is `"a`, and the rest is taken for a parameter:
"501 5.5.4 Invalid parameter". A MAIL with such a reverse-path likewise. Tests:
`A_quoted_local_part_is_one_local_part` (an "@", a ">"),
`A_quoted_local_part_with_an_angle_bracket_is_a_reverse_path`,
`A_quoted_local_part_with_an_at_sign_is_relayed_to_its_domain`;
`A_quoted_local_part_with_a_space_is_a_local_recipient` is the guard.

Fixed: `SmtpPath` ends the path at the ">" after the mailbox, quoted-pairs taken as they
are, and the domain is what follows the local part - for the session, and for every
address it groups and checks.

### S-33
**Closed** in [Vanaheimr/Hermod#288](https://github.com/Vanaheimr/Hermod/pull/288)
(`cca86d1c`). **HELP and EXPN were unknown commands, VRFY without an argument was 252**
(`SMTPSession.cs:320` to `:328`): HELP and EXPN fall to the default, "500 5.5.1
Unrecognized command", and count as invalid commands; VRFY is 252 whatever follows it,
nothing included. RFC 5321 §4.1.1.8: "SMTP servers SHOULD support HELP without arguments";
§4.2.4: "502 SHOULD be used when the command is actually recognized by the SMTP server,
but not implemented. If the command is not recognized, code 500 SHOULD be returned"; §7.3:
"If a site disables these commands for security reasons, the SMTP server MUST return a 252
response". §4.1.1.6: vrfy = "VRFY" SP String CRLF. Tests:
`HELP_without_an_argument_is_answered_with_help`,
`EXPN_is_answered_as_a_command_that_is_known`,
`VRFY_without_an_argument_is_a_syntax_error`; `HELP_in_a_transaction_leaves_it_open` is
the guard.

Fixed: HELP is 214, with an argument or without, at any time; EXPN is 502; VRFY without
its string is 501.

### S-34
**Closed** in [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290)
(`8ac4ccb1`). **An ORCPT of the UTF-8 address type, in UTF-8, was refused**
(`ESMTPParameters.cs:217` to `:220`): ORCPT has to be xtext, ASCII only, also after "MAIL
FROM:<...> SMTPUTF8". RFC 6533 §3: "An SMTP server that advertises both the SMTPUTF8
extension [RFC6531] and the DSN extension [RFC3461] MUST accept a UTF-8 address type in
the ORCPT parameter including 8-bit UTF-8 characters" - utf-8-addr-unitext. Hermod
advertises both; "RCPT TO:<jörg@hermod.test> ORCPT=utf-8;jörg@hermod.test" is 501, and a
client that does as RFC 6533 says loses the recipient. Test:
`An_ORCPT_of_the_UTF_8_address_type_in_UTF_8_is_accepted`;
`An_ORCPT_of_the_UTF_8_address_type_in_ASCII_is_accepted` - utf-8-addr-xtext, "\x{F6}" -
is the guard.

Fixed: in an SMTPUTF8 transaction an ORCPT of the UTF-8 address type is utf-8-addr-unitext
- UTF-8 and "\x{HEXPOINT}"; in another one utf-8-addr-xtext, as before.

### S-35
**Closed** in [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294)
(`78d89917`). **A local domain in the other form was a relay request**
(`SMTPServerConfig.cs:247` to `:254`, `IsLocalDomain`): the recipient domain is compared
with `LocalDomains` as a string, case-insensitively, and nothing else. "bücher.test" and
"xn--bcher-kva.test" are one domain - its U-labels and its A-labels (RFC 5890 §2.3.2.1) -
and RFC 6531 §3.7 has the client write either: "When RFC 5321 specifies a domain name,
the internationalized domain name SHOULD be in U-label form if the SMTPUTF8 extension is
supported; otherwise, it SHOULD be in A-label form." A server configured with the
A-labels, as the domain is in the DNS, answers "RCPT TO:<alice@bücher.test>" of an
SMTPUTF8 transaction with "550 5.7.1 Relay access denied"; one configured with the
U-labels refuses the A-labels a client without SMTPUTF8 has to send. Mail for the
server's own domain is refused, by a client that does what the RFC says. Test:
`A_recipient_of_a_local_domain_in_either_form_is_local`, two cases; the third, the same
form on both sides, is the guard.

Fixed: a domain is local in either form, however `LocalDomains` writes it:
`Idna.SameDomain` compares A-labels, and a `LocalDomainCheck` is asked about the domain
as given, its A-labels and its U-labels.

### S-36
**Closed** in [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294)
(`78d89917`). **A server named in U-labels wrote them into its greeting and its reply to
EHLO** (`SMTPSession.cs:131`, `:366`): `config.Hostname` as it is, "220 mx.bücher.test
ESMTP" and "250-mx.bücher.test Hello" - octets above 127, written as Latin-1. RFC 6531
§3.7.1: "If the SMTPUTF8-aware SMTP server provides domain names in the EHLO response,
they MUST be in the form of LDH labels or A-labels", and the greeting comes before any
client could have said it takes UTF-8 (RFC 5321 §4.2: Greeting = "220 " ( Domain /
address-literal ), Domain the LDH grammar of §4.1.2). Test:
`The_server_names_itself_in_A_labels_in_its_greeting_and_its_reply_to_EHLO`.

Fixed: the server names itself by the A-labels of its `Hostname` - in the greeting, the
reply to EHLO, the 221, the 421 of a timeout and the "by" of the Received field.

### S-37
**Closed** in [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297)
(`7cf5dac1`). **The longest PLAIN response was "500 Line too long"**
(`SMTPSession.cs:135`, `ReadLineAsync(config.MaxCommandLineLength)` for every line, the
lines of an AUTH exchange included; `SMTPServerConfig.cs:100`, 1024 octets). RFC 4616 §2:
"Servers MUST be capable of accepting authzid, authcid, and passwd productions up to and
including 255 octets" - 767 octets of PLAIN message, 1024 of base64; RFC 4954 §4: "Note
that these [BASE64] strings can be much longer than normal SMTP commands. Clients and
servers MUST be able to handle the maximum encoded size of challenges and responses
generated by their supported authentication mechanisms. This requirement is independent
of any line length limitations the client or server may have in other parts of its
protocol implementation. (At the time of writing of this document, 12288 octets is
considered to be a sufficient line length limit for handling of deployed authentication
mechanisms.)" "AUTH PLAIN " and the 1024 octets are 1037 with CR LF, the response alone
after "334 " 1026: both are "500 5.5.6 Line too long", for credentials that are right.
Tests: `The_longest_PLAIN_initial_response_signs_in`,
`The_longest_PLAIN_response_after_the_challenge_signs_in`;
`A_long_identity_and_password_without_authzid_sign_in` - the same account, 684 octets of
base64 - is the guard.

Fixed: the session reads every line up to `SMTPServerConfig.MaxAuthLineLength`, 12288
octets as RFC 4954 §4 suggests, and holds a line that is neither an AUTH command nor a
line of its exchange to `MaxCommandLineLength`, as before.

### S-38
**Closed** in [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297)
(`7cf5dac1`). **Spaces and tabs in a SASL response were ignored, not refused**
(`AuthHandler.cs:60`, `Convert.FromBase64String`, which skips white space;
`SMTPSession.cs:441`, the initial response is all that follows the mechanism, spaces
included). RFC 4954 §4: "servers and clients MUST reject (and not ignore) any character
not explicitly allowed by the BASE64 alphabet, and MUST reject any sequence of BASE64
characters that contains the pad character ('=') anywhere other than the end of the
string"; its grammar has initial-response = base64 / "=", and AUTH one SP before it.
"AUTH PLAIN AGFsaWNl AGNvcnJl...", the same with a tab after the 334, or with a space at
the end, are 235. Test: `A_response_that_is_no_base64_is_refused`, four cases; a pad
character inside the response and a response without its pad characters, which
`Convert.FromBase64String` refuses already, are the guards.

Fixed: `SaslBase64.Decode` takes the alphabet in groups of four, the pad character at the
end only, "=" and the empty text as no octets; anything else is 501 5.5.2.

### S-39
**Closed** in [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297)
(`7cf5dac1`). **A line too long in an AUTH exchange left the exchange open**
(`SMTPSession.cs:142`: "500 5.5.6 Line too long", and `continue` - `_inAuthExchange`,
`:193`, stays set). RFC 4954 §4: "If, during an authentication exchange, the server
receives a line that is longer than the server's authentication buffer, the server fails
the AUTH command with the 500 reply." The AUTH command failed, the client goes on with a
command - and the server takes it for the next SASL response: "NOOP" is valid base64, and
is answered "535 5.7.8"; a MAIL is answered 501 and lost, a new AUTH counts as a failed
attempt. Test: `A_line_too_long_in_the_exchange_fails_the_AUTH_command`;
`A_cancelled_exchange_is_over` is the guard.

Fixed: the 500 5.5.6 ends the exchange; the next line is a command.

### S-40
**Closed** in [Vanaheimr/Hermod#297](https://github.com/Vanaheimr/Hermod/pull/297)
(`7cf5dac1`). **A user store that could not be asked was 535** (`PlainAuthHandler.cs:83`,
`LoginAuthHandler.cs:99`: any exception is "535 5.7.8 Authentication failed"). RFC 4954
§6: "454 4.7.0 Temporary authentication failure - This response to the AUTH command
indicates that the authentication failed due to a temporary server failure. The client
SHOULD NOT prompt the user for another password in this case"; 535 5.7.8 is "invalid or
insufficient authentication credentials". With the user database down, every client is
told its password is wrong: a mail program asks its user for another one, an application
gives up on credentials that are right, a fail2ban counts the failures - and the
`ConnectionTracker` does, `MaxAuthAttemptsPerIpPerHour`. Test:
`A_user_store_that_is_down_is_a_temporary_failure`, PLAIN and LOGIN.

Fixed: an exception of the user store is `AuthResult.TemporaryFailure`, "454 4.7.0
Temporary authentication failure", for PLAIN, LOGIN, SCRAM-SHA-256 and EXTERNAL - neither
counted as a failed attempt nor delayed.

### S-41
**Closed** in [Vanaheimr/Hermod#302](https://github.com/Vanaheimr/Hermod/pull/302)
(`a55c65eb`). **A server that was stopped closed every session without a word**
(`SMTPSession.cs:1977`: a read cancelled by `SMTPServer.Stop`, `SMTPServer.cs:445`, is
taken for a lost connection, and the session ends; no reply). RFC 5321 §3.8: "An SMTP
server MUST NOT intentionally close the connection under normal operational circumstances
(see Section 7.8) except: ... After detecting the need to shut down the SMTP service and
returning a 421 response code. This response code can be issued after the server receives
any command or, if necessary, asynchronously from command receipt"; and "An SMTP server
that is forcibly shut down via external means SHOULD attempt to send a line containing a
421 response code to the SMTP client before exiting". A client in the middle of a
transaction sees the connection drop, and cannot tell a server that went away from a
network that broke. Test: `A_server_that_shuts_down_says_421_before_it_closes` - after
the greeting, after EHLO, in a mail transaction, in the middle of DATA.

Fixed: a session the server stops says "421 4.3.2 ... Service shutting down, closing
connection" before it closes - in the middle of DATA or of a BDAT chunk too, and what was
not answered with 250 is not taken; not after QUIT or a timeout, which have had their
reply. A client that does not read holds the shutdown up for five seconds at most.

### S-42
**Closed** in [Vanaheimr/Hermod#302](https://github.com/Vanaheimr/Hermod/pull/302)
(`a55c65eb`). **A parameter that may be given once, given twice with the same value, was
taken** (`ESMTPParameters.cs:106`: a keyword given twice is refused only with two
different values, and MT-PRIORITY always). RFC 3461 §4.5: "The RET and ENVID parameters
MUST NOT appear more than once each in any single MAIL command. If more than one of
either of these parameters appears in a MAIL command, the ESMTP server SHOULD respond
with "501 syntax error in parameters or arguments"", and the same for NOTIFY and ORCPT on
RCPT; RFC 1870 §6: "Only one SIZE parameter may be specified in a single MAIL command".
"MAIL FROM:<...> RET=HDRS RET=HDRS" is 250. The rule that takes SMTPUTF8 twice -
CPython's smtplib adds one of its own next to its caller's - holds for every parameter.
Test: `A_parameter_given_twice_is_501` - RET, ENVID, SIZE, NOTIFY, ORCPT; guard:
`Each_parameter_once_is_taken`.

Fixed: RET, ENVID, SIZE, NOTIFY, ORCPT and MT-PRIORITY given a second time are "501 5.5.4
... given more than once", with the same value too; any other parameter given twice with
the same value - SMTPUTF8, BODY, which smtplib adds of its own - is still taken.

### S-43
**Closed** in [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308)
(`364c9cb8`). **An Authentication-Results field of this server's, brought along, was kept**
(`SMTPSession.cs:1430`: the server's own field goes above the message as it came;
nothing of the message's header is looked at). RFC 8601 §5: "any MTA conforming to this
specification MUST delete any discovered instance of this header field that claims, by
virtue of its authentication service identifier, to have been added within its trust
boundary but that did not come directly from another trusted MTA. For example, an MTA for
example.com receiving a message MUST delete or otherwise obscure any instance of this
header field bearing an authentication service identifier indicating that the header field
was added within example.com prior to adding its own header fields." A sender writes
"Authentication-Results: mx.hermod.test; dkim=pass header.d=bank.example; dmarc=pass
header.from=bank.example" into its message, and the mailbox holds two fields of
mx.hermod.test - the filter or MUA that trusts that authserv-id reads either. Test:
`A_forged_Authentication_Results_field_of_this_server_is_removed` - the authserv-id as it
is, in other case, with version 1.

Fixed: before the server adds its own field, it takes out of the header every
Authentication-Results field whose authserv-id is its name - compared as a domain name,
in any case, A-labels and U-labels alike, after a comment, quoted or not
(`AuthenticationResultsFields.WithoutForeign`). It trusts no other MTA to add fields in
its name. Fields of other ADMDs are passed on as they came.

### S-44
**Closed** in [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308)
(`364c9cb8`). **An Authentication-Results field of a version not supported was kept** (as S-43).
RFC 8601 §5: "An MTA SHOULD remove any instance of this header field bearing a version
(express or implied) that it does not support. However, an MTA MUST remove such a header
field if the SMTP connection [SMTP] relaying the message is not from a trusted internal
MTA" - and Hermod has no notion of one. Version 1 is the only one there is: "Authentication-
Results: mx.elsewhere.example 2; dmarc=pass header.from=bank.example" is delivered as it
came. Test: `An_Authentication_Results_field_of_a_version_not_supported_is_removed`.

Fixed: a field of any version but 1 is taken out with them.

### S-45
**Closed** in [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308)
(`364c9cb8`). **The SPF result named the local-part of the reverse-path** (`SMTPSession.cs:1740`:
"smtp.mailfrom=" and the whole reverse-path). RFC 8601 §2.7.2: "If the retrieved sender
policies used to evaluate SPF do not contain explicit provisions for authenticating the
local-part (see Section 3.4.1 of [MAIL]) of an address, the "pvalue" reported along with
results for this mechanism SHOULD NOT include the local-part or the following "@"
character"; §4: "an MTA adding this header field SHOULD NOT include any data that have not
been authenticated by the method(s) being applied". An SPF pass for spf-domain.test reads
"spf=pass smtp.mailfrom=alice@spf-domain.test" - as if alice had been authenticated. Test:
`The_SPF_result_names_the_domain_SPF_authenticated_not_the_local_part`.

Fixed: smtp.mailfrom is the domain of the reverse-path.

### S-46
**Closed** in [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308)
(`364c9cb8`). **An SMTPUTF8 transaction was received "with ESMTP"** (`SMTPSession.cs:1797`: the
protocol is ESMTP, with S for TLS and A for AUTH, whatever MAIL said). RFC 6531 §3.7.3:
"The protocol value of the 'WITH' clause when this extension is used is one of the SMTPUTF8
values specified in the "IANA Considerations" section of this document" - UTF8SMTP,
UTF8SMTPA, UTF8SMTPS, UTF8SMTPSA (§4.3); §3.1 item 11: "their use should be reflected in
the trace field WITH keywords as appropriate [RFC3848]". Test:
`An_SMTPUTF8_transaction_is_received_with_UTF8SMTP`; guard:
`A_transaction_without_SMTPUTF8_is_received_with_ESMTP`.

Fixed: "with UTF8SMTP", and with S and A as ESMTP has them.

### S-47
**Closed** in [Vanaheimr/Hermod#308](https://github.com/Vanaheimr/Hermod/pull/308)
(`364c9cb8`). **A server named in U-labels wrote A-labels into the Received field of an
SMTPUTF8 transaction** (`SMTPSession.cs:1815`: "by" `ServerName`, `:1971`: the A-labels of
the host name, always - S-36). RFC 6531 §3.7.3: "When an SMTPUTF8-aware SMTP server adds a
trace field to a message that was or will be transmitted with the SMTPUTF8 parameter
included in the MAIL commands, that server SHOULD use the U-label form for
internationalized domain names in the new trace field"; and only "If the messages that
include trace fields are sent ... without the SMTPUTF8 parameter included in the MAIL
commands, trace field values must conform to RFC 5321". Test:
`In_an_SMTPUTF8_transaction_the_server_names_itself_in_U_labels_in_the_Received_field`;
guard: `Without_SMTPUTF8_the_server_names_itself_in_A_labels_in_the_Received_field`.

Fixed: in the Received field and as the authserv-id of Authentication-Results the server
names itself in its U-labels for an SMTPUTF8 transaction, in its A-labels otherwise - the
authserv-id was the configured name as it stood, U-labels in every message.

### S-48
**Closed** in [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312)
(`fd7c323c`). **The default store writes what DNS says into the stored header as it is**
(`MailStorage/FileMailStorage.cs:45`: `AddHeader` appends name, ": ", value and CR LF;
`:58`: `X-SPF-Record` is the SPF record of the sender's domain, the TXT record as it came -
`DNSVerifier.cs:643` takes any record that begins with "v=spf1 " for one, and keeps it when
its syntax is wrong, as the permerror's record; `:60` and `:64`: `X-DKIM-Details`, `X-MX-Records`
likewise). RFC 5322 §2.2: "A field body MUST NOT include CR and LF except when used in
'folding' and 'unfolding'". A TXT record is octets, line breaks among them, and the SPF record
of the sender's domain is the sender's to publish: "v=spf1 -all<CR><LF>X-DMARC-Result: Pass"
makes the stored header say `X-DMARC-Result: None`, then `X-DMARC-Result: Pass` - a DMARC
pass the server never found, in the file whatever reads the store reads; a bare LF or a bare
CR does the same for a reader that takes it for a line end. And an empty line in the record
ends the header there: the message's own fields - From, Subject, the server's
Authentication-Results and Received - are body. `FileMailStorage` is the store of every
`SMTPServer` that is given none (`SMTPServer.cs:102`). Tests:
`A_line_break_in_a_DNS_record_makes_no_header_field_of_the_stored_message` - CR LF, LF, CR -,
`An_empty_line_in_a_DNS_record_does_not_end_the_stored_header`; guard:
`With_an_SPF_record_of_the_usual_kind_the_stored_header_is_whole`.

Fixed: a value goes into the header as a field body. Each run of control characters
in it - CR, LF, NEL and the others but HTAB - and of U+2028 and U+2029 is one space,
and a value whose line would be longer than 998 octets is folded before white space in
it (RFC 5322 §2.1.1); unfolded, it is the value again.

### S-49
**Closed** in [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312)
(`fd7c323c`). **The default store writes fields of its own before the Return-Path**
(`MailStorage/FileMailStorage.cs:47` to `:64`: `X-Envelope-From`, `X-Envelope-To`,
`X-Received-At` and the verification results go first, `:73`: the message after them).
RFC 5321 §4.4: "When the delivery SMTP server makes the 'final delivery' of a message, it
inserts a return-path line at the beginning of the mail data"; RFC 5322 §3.6: "the trace
header fields and resent header fields MUST NOT be reordered, and SHOULD be kept in blocks
prepended to the message". The message as the server hands it to the store begins with its
Return-Path (S-29); the stored file does not - a reader that takes the first line for where
bounces go, or the first fields for the trace block, reads the store's own. Tests:
`A_stored_message_begins_with_its_Return_Path`, `A_stored_bounce_begins_with_an_empty_Return_Path`.

Fixed: the store's fields go behind the Return-Path, a folded one too; first only in a
message that has none.

### S-50
**Closed** in [Vanaheimr/Hermod#312](https://github.com/Vanaheimr/Hermod/pull/312)
(`fd7c323c`). **A message whose Message-ID is too long for a file name cannot be stored**
(`MailStorage/FileMailStorage.cs:39` and `:40`: the file is named after the Message-ID, of
whatever length; a name of more than 255 characters is none NTFS or ext4 take, the write
throws, and `SMTPSession.cs:1554` answers 451). RFC 5322 §3.6.4: `msg-id = [CFWS] "<"
id-left "@" id-right ">" [CFWS]`, of no length of its own but the line's (§2.1.1); RFC 5321
§4.5.3.1: "To the maximum extent possible, implementation techniques that impose no limits
on the length of these objects should be used". A Message-ID of 300 characters - a valid
message - is refused with 451 at every try, until its sender gives up and bounces it.
Tests: `A_message_with_a_long_Message_ID_is_stored` - 300 and 900 characters; guard:
`Two_messages_with_one_Message_ID_are_both_stored`.

Fixed: a Message-ID of more than 100 octets names the file by its beginning - cut
between characters, not inside one - and 16 hex digits of the SHA-256 of the whole of
it, so that long Message-IDs that begin alike name files of their own; a shorter one
names it as before.

### S-51
**Closed** in [Vanaheimr/Hermod#335](https://github.com/Vanaheimr/Hermod/pull/335) (`c7233d17`). **An EHLO name or a path longer than RFC 5321 allows was taken, and written into
a header line of more than 998 characters** (`SMTPSession.cs:397`, `:406`: an EHLO or HELO
argument of any length is taken; `:764`, `:877`: so is a path; `:1808`: the Received field
names the EHLO name, `:1824` the one recipient, `:1528` the Return-Path the reverse-path,
each on one line; `DsnGenerator.cs:312`: so does Final-Recipient). RFC 5321 §4.5.3.1.2: "The
maximum total length of a domain name or number is 255 octets"; §4.5.3.1.1, §4.5.3.1.3: a
local-part of 64 octets, a path of 256; §4.5.3.1: "Objects larger than these sizes SHOULD be
avoided when possible", clients "MUST be prepared for a server to reject them" - §4.5.3.1.9,
"501 Path too long". Taken all the same, within the command line of 1024 octets, they make
lines that RFC 5322 §2.1.1 forbids: "Each line of characters MUST be no more than 998
characters". An EHLO name of 1000 octets is a Received line of 1037 characters, a reverse-path
of 997 a Return-Path of 1010, a forward-path of 1004 a line of 1010 in Received, and a
forward-path of 989 with NOTIFY=SUCCESS a Final-Recipient of 1012 in the delivered DSN. Tests:
`No_header_line_of_more_than_998_characters` - the EHLO name, the reverse-path, the
forward-path, the delivered DSN; refused is as good as written within the limit; guard:
`Names_and_paths_of_the_sizes_RFC_5321_asks_for_are_taken` - an EHLO name of 255 octets, a
reverse-path of 256, a local-part of 64.

Fixed: a reverse-path of more than 256 octets is answered with `501 5.1.7 Path too long`, a
forward-path with `501 5.1.3 Path too long` (§4.5.3.1.9) - "<", the mailbox and ">", in
octets of UTF-8 -, and an EHLO or HELO argument of more than 255 octets with 501; what is
taken fits in the lines it goes into.

### S-52
**Closed** in [Vanaheimr/Hermod#335](https://github.com/Vanaheimr/Hermod/pull/335) (`c7233d17`). **EHLO and HELO repeated an argument longer than a domain name in a reply line of
more than 512 octets** (`SMTPSession.cs:403`: "Hello" and the HELO argument; `:415`: the first
line of the EHLO reply, the same). RFC 5321 §4.5.3.1.5: "The maximum total length of a reply
line including the reply code and the <CRLF> is 512 octets. More information may be conveyed
through multiple-line replies" - all a client has to be able to read (§4.5.3.1). An argument
of 1000 octets, which is no domain name (§4.5.3.1.2: 255 octets), is answered with a reply
line of 1027 octets to EHLO, of 1033 to HELO. Tests:
`No_reply_line_of_more_than_512_octets` - EHLO, HELO; guard: the EHLO name of 255 octets in
`Names_and_paths_of_the_sizes_RFC_5321_asks_for_are_taken`.

Fixed: an EHLO or HELO argument of more than 255 octets is answered with 501 - no enhanced
status code, as RFC 2034 §4 has it for HELO and EHLO - and greets nobody; one of 255 octets
is greeted on a line of less than 512.

### S-53
**Closed** in [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) (`fc8c2ec1`). **A BDAT with an argument outside the grammar was taken** (`SMTPSession.cs:1182`:
the arguments are split at white space; `:1183`: the size is read by `Int64.TryParse`, which
takes a sign; `:1189`: the second argument is LAST or else nothing, and a third is not looked
at). RFC 3030 §2: `bdat-cmd ::= "BDAT" SP chunk-size [ SP end-marker ] CR LF`, `chunk-size ::=
1*DIGIT`, `end-marker ::= "LAST"`; RFC 5321 §4.2.2: "501 Syntax error in parameters or
arguments". `BDAT 12 FOO` is a chunk that is not the last - 250, "12 bytes received,
continue" -, `BDAT 12 LAST X` the last one, and the message is delivered; so is `BDAT +12
LAST`. The client meant something the server does not know, and the server delivered what it
guessed. Postfix answers all three with `521 5.5.4 Syntax: BDAT count [LAST]` and closes the
connection. Tests: `A_BDAT_outside_the_grammar_is_a_syntax_error` - an end-marker that is not
LAST, an argument after LAST, a chunk-size with a sign; one reply, 501 - or 421 or 521 and
the connection closed -, and nothing to the chunk, which is two NOOPs; guard:
`A_BDAT_the_grammar_allows_is_taken` - `bdat 18 last` (RFC 5321 §2.4: "Verbs and argument
values [...] are not case sensitive") and a chunk-size with leading zeros.

Fixed: a chunk-size is ASCII digits and nothing else; an end-marker that is not LAST, or an
argument after it, is `501 5.5.4 Syntax: BDAT size [LAST]` once the chunk is read and
discarded, and the transaction is gone.

### S-54
**Closed** in [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) (`fc8c2ec1`). **A BDAT whose size could not be read was answered with 501, and its chunk read as
commands** (`SMTPSession.cs:1183`: no size, a negative one or one that is not an `Int64`, and
the server answers `501 5.5.4 Syntax: BDAT size [LAST]` and reads the next line as a command).
RFC 3030 §2: "The message data is sent immediately after the trailing <CR> <LF> of the BDAT
command line", and "If a failure occurs after a BDAT command is received, the receiver-SMTP
MUST accept and discard the associated message data before sending the appropriate 5XX or
4XX code". A client that sends `BDAT LAST 12`, `BDAT -12 LAST` or `BDAT
99999999999999999999 LAST` - a size of 20 digits, which the grammar allows (`1*DIGIT`) -
sends the chunk right after it; the server that cannot tell where the chunk ends reads its
octets as commands, and a chunk of "NOOP" lines is answered `501`, `250`, `250`. What the
message holds is taken for SMTP: S-2 once more, for the BDAT whose chunk the server cannot
find. Postfix answers `521 5.5.4 Syntax: BDAT count [LAST]` and closes the connection.
Tests: `The_chunk_of_a_BDAT_whose_size_is_not_read_is_no_command` - LAST where the size goes, a
negative size, a size of 20 digits: no reply to the chunk's NOOPs, one reply at most.

Fixed: a BDAT without a size that can be read - not 1*DIGIT, or more than an `Int64` holds -
is answered with `421 4.5.4`, and the connection closed (RFC 5321 §3.8: a server that closes
says 421); nothing after it is read as a command.

### S-55
**Closed** in [Vanaheimr/Hermod#338](https://github.com/Vanaheimr/Hermod/pull/338) (`fc8c2ec1`). **A RCPT after the first chunk of a message was taken, and the message went to its
recipient too** (`SMTPSession.cs:876`: RCPT asks for MAIL first, and for nothing else; the
chunks received, `_inBdatSequence`, do not count). RFC 5321 §4.1.4: "a mail transaction
consists of a transaction beginning command, one or more RCPT commands, and a DATA command,
in that order", "If the commands in a transaction are out of order to the degree that they
cannot be processed by the server, a 503 failure reply MUST be returned"; RFC 3030 §2: "After
all MAIL and RCPT responses are collected and processed, the message is sent using a series of
BDAT commands". After a first BDAT and its 250, `RCPT TO:<bob@hermod.test>` is 250, and the
message the next `BDAT ... LAST` ends goes to alice and to bob - a recipient named after part
of the message was sent, which DATA cannot have. Postfix answers `503 5.5.1 Error: RCPT after
BDAT`. Test: `A_RCPT_between_two_chunks_is_503` - 503, and the message is not bob's; guards:
`A_MAIL_between_two_chunks_is_503`, `A_NOOP_between_two_chunks_changes_nothing` (§4.1.4: "The
NOOP, HELP, EXPN, VRFY, and RSET commands can be used at any time"),
`A_RSET_between_two_chunks_clears_them` (RFC 3030 §2: RSET "clears all segments sent during
that transaction"), `An_EHLO_between_two_chunks_aborts_the_message` (§4.1.4: "exactly as if a
RSET command had been issued").

Fixed: a RCPT after a chunk is `503 5.5.1 RCPT after BDAT`, and the transaction goes on with
the recipients named before.

### S-56
**Closed** in [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) (`1a466316`). **A submitted message without Date or From, or with a From that names no domain, was
relayed and delivered as it was** (`SMTPSession.cs:1508`: the message is the trace fields and
the octets that arrived, nothing else; `:1601`, `:1639`: so it is stored, so it is queued).
RFC 6409 §8: "Any message forwarded or delivered by the MSA MUST conform to the requirements
of [SMTP-MTA] and [MESSAGE-FORMAT]"; RFC 5322 §3.6: "The only required header fields are the
origination date field and the originator address field(s)", and §3.4.1: `addr-spec =
local-part "@" domain`. alice, signed in on the submission port, sends a message with From
and no Date: it is queued for bob@remote.example, and delivered to alice@hermod.test, without
a Date; one with Date and no From, or with `From: alice`, goes on the same. RFC 5321 §6.4 lets
"one used as the target of SMTP as an initial posting (message submission) protocol" add "a
date, time, or time zone when none appears" and correct "addresses to proper FQDN format";
RFC 6409 §4.1 has 554 for a message it refuses. A message handed to an `IMailSubmission`
application is the application's to complete, and not tested here. Tests:
`A_submitted_message_goes_on_as_RFC_5322_has_it` - no Date, relayed; no Date, delivered; no
From; a From without a domain: refused, or relayed or delivered with one Date, one From, and
fully qualified addresses in it; guard: `A_message_from_another_server_is_delivered_as_it_came`
(§6.4: "These changes MUST NOT be applied by an SMTP server that provides an intermediate
relay function").

Fixed: for a client signed in and no application, a message without From, or with an address
in it that is no mailbox at a fully qualified domain, is `554 5.6.0` at the end of data; one
without Date gets one, the time it is taken, below the trace fields. Mail from other servers
is not touched.

### S-57
**Closed** in [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) (`1a466316`). **A submitted message without a Message-ID went on without one** (`SMTPSession.cs:1508`,
as S-56). RFC 6409 §8.3: "The MSA SHOULD add or replace the 'Message-ID' field, if it lacks
it, or it is not valid syntax"; RFC 5322 §3.6.4: "every message SHOULD have a "Message-ID:"
field"; RFC 5321 §6.4: "Addition of a message-id field when none appears". The receivers of
the message are left to tell it from others by nothing - and some refuse a message without
one. Test: `A_submitted_message_without_a_Message_ID_gets_one` - one Message-ID, a msg-id
(`"<" id-left "@" id-right ">"`); guards: `The_Message_ID_of_a_submitted_message_is_kept` -
one of valid syntax, and the Date the client gave, go on as they are;
`A_message_from_another_server_is_delivered_as_it_came` - no Message-ID added to mail that is
no submission.

Fixed: a submitted message without Message-ID gets `<uuid@hostname>`, below the trace fields;
one the client gave is kept.

### S-58
**Closed** in [Vanaheimr/Hermod#340](https://github.com/Vanaheimr/Hermod/pull/340) (`1a466316`). **A single-label domain in the envelope of a submission was taken, and the message
queued for it** (`SMTPSession.cs:764`, `:937`: a reverse-path and a forward-path are taken
whatever their domain; `:972`: a recipient not local is relayed). RFC 6409 §4.2: "The MSA
MUST ensure that all domains in the SMTP envelope are fully qualified", "Reply code 554 is to
be used to reject a MAIL, RCPT, or DATA command that contains improper domain references".
`RCPT TO:<bob@intranet>` from alice, signed in, is 250, and the message is queued for the
domain "intranet"; `MAIL FROM:<alice@intranet>` is 250, and the message is relayed with that
reverse-path - for the next hop to bounce it to a domain that is none. Tests:
`The_envelope_of_a_submission_is_fully_qualified` - a recipient at a single-label domain, a
sender at one: refused, or relayed with an envelope of fully qualified domains.

Fixed: for a client signed in and no application, a reverse-path at a domain of one label is
`554 5.1.8`, a forward-path `554 5.1.2`; an address literal is fully qualified, and
`RCPT TO:<postmaster>` is this server's postmaster, as before.

### S-59
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **A path with no address literal was taken in MAIL and RCPT** (`SmtpPath.cs:135`:
the mailbox is what lies between "<" and ">", and its domain is not read). RFC 5321 §4.1.2:
`Mailbox = Local-part "@" ( Domain / address-literal )`; §4.1.3: `IPv4-address-literal = Snum
3("."  Snum)`, `IPv6-address-literal = "IPv6:" IPv6-addr`, `General-address-literal =
Standardized-tag ":" 1*dcontent`, and "Snum = 1*3DIGIT ; representing a decimal integer value
in the range 0 through 255". `RCPT TO:<bob@[300.1.1.1]>`, `<bob@[1.2.3]>`, `<bob@[]>`,
`<bob@[IPv6:zz::1]>`, `<bob@[IPv6:1.2.3.4]>` and `<bob@[192.0.2.1>`, its bracket never closed,
are 250, and so is `MAIL FROM:<bob@[300.1.1.1]>`: the relay queues the message for a host that
does not exist, and bounces it afterwards - to a sender whose address may be none either. 501
answers a syntax error in an argument (§4.2.2), 553 a mailbox "syntax incorrect". Test:
`A_path_with_no_address_literal_is_refused`, seven cases; guard:
`A_path_with_an_address_literal_is_accepted` - `[192.0.2.1]`, `[IPv6:2001:db8::1]`,
`[IPv6:::ffff:192.0.2.1]`.

Fixed: the new `AddressLiteral` reads the grammar of §4.1.3 - four Snum of one to three decimal
digits, each 255 at most; after "IPv6:", without regard to case, IPv6-full, IPv6-comp,
IPv6v4-full and IPv6v4-comp as written, "::" for at least two groups of zeros; no other
Standardized-tag, since none is registered. A path whose domain holds a bracket is taken only
when that domain is an address literal; otherwise it is 501 5.5.4.

### S-60
**Closed** in [Vanaheimr/Hermod#382](https://github.com/Vanaheimr/Hermod/pull/382) (`069722ed`). **An A record of a DNS blocklist outside 127.0.0.0/8, or in 127.255.255.0/24, did not
list the client** (`DNSVerifications/DNSVerifier.Blocklists.cs:97` to `:108`: an answer whose
first octet is not 127 is "no answer of a blocklist", one in 127.255.255.0/24 "refused the
question" - both are logged and not counted). RFC 5782 §6: "A client MUST interpret any returned
A record as meaning that an address or domain is listed in a DNSxL." That its value SHOULD lie
in 127.0.0.0/8 (§2.3) is the list's duty, not a condition of the client's reading. The list of
the test names its test address 127.0.0.2 and not 127.0.0.1, as §5 has it, so the answer is the
list's and no resolver's that answers every name; a client it names with `192.0.2.1` or
`127.255.255.254` is served. What the filter defends against - a resolver or a parked domain
that answers every name, Spamhaus refusing a question that came through a public resolver - is
what the test entries of §5 tell (S-61): a list that answers so answers for 127.0.0.1 too. Test:
`Any_A_record_lists_the_client` - `192.0.2.1`, `127.255.255.254`; guards: the same for
`127.0.0.10`, the bit mask `127.0.0.6` and the two sublists `127.0.1.1` and `127.0.1.2`;
`A_TXT_record_alone_does_not_list_the_client` (§2.1: "Client software MUST check the A
record"); `An_IPv4_client_the_list_does_not_name_is_served`; `A_parked_domain_refuses_nobody`.

Fixed: the first A record a list answers is the listing, whatever its value; that it lies
outside 127.0.0.0/8 no longer keeps it out. What the filter defended against is told by the
test entries now (S-61).

### S-61
**Closed** in [Vanaheimr/Hermod#382](https://github.com/Vanaheimr/Hermod/pull/382) (`069722ed`). **A DNS blocklist that named 127.0.0.1 - one that answers every name with 127.0.0.2 -
was used: every client was refused** (`DNSVerifications/DNSVerifier.Blocklists.cs:49` to `:66`:
the client's address is asked about, and nothing else). RFC 5782 §5: "IPv4-based DNSxLs MUST
contain an entry for 127.0.0.2 for testing purposes. IPv4-based DNSxLs MUST NOT contain an entry
for 127.0.0.1"; "The combination of a test address that MUST exist and an address that MUST NOT
exist allows a client system to check that a domain still contains DNSxL data, and to defend
against DNSxLs that deliberately or by accident install a wildcard that returns an A record for
all queries. DNSxL clients SHOULD periodically check appropriate test entries to ensure that the
DNSxLs they are using are still operating." A list whose zone answers every name with
127.0.0.2 - a list that "lists the world" when it is given up, or by a mistake in its zone -
has the server refuse every client that is not signed in, with 554 5.7.1 at RCPT, until
someone takes the list out of the configuration; only the postmaster is reached. The answer
outside 127.0.0.0/8 of a parked domain is kept out only by the filter of S-60. Test:
`A_list_that_names_127_0_0_1_refuses_nobody`; guard: `A_parked_domain_refuses_nobody`.

Fixed: with the client's own question the test entries of its address family are asked -
127.0.0.1 and 127.0.0.2, or ::FFFF:7F00:1 and ::FFFF:7F00:2. A list that names the entry that
must not exist answers every name: it is not used, and a warning is logged; one without the
entry that must exist is logged, and still used. What they said holds for
`DnsBlocklistConfig.TestEntriesInterval`, 5 minutes by default; a check that cannot be made -
the list did not answer - is no verdict, and the list is not used for that client.

### S-62
**Closed** in [Vanaheimr/Hermod#383](https://github.com/Vanaheimr/Hermod/pull/383) (`271cb978`). **The reply to HELO did not name the server** (`SMTPSession.cs:403`: `250 Hello
{hostname}, pleased to meet you`). RFC 5321 §4.1.1.1, of EHLO and HELO alike: "The SMTP server
identifies itself to the SMTP client in the connection greeting reply and in the response to
this command." The reply to EHLO does - "250-mx.hermod.test Hello client.example", as
ehlo-ok-rsp = "250" SP Domain [ SP ehlo-greet ] has it -, the reply to HELO begins with
"Hello" and names the client alone. A client that falls back to HELO (§3.2) - an older one, or
one whose EHLO was refused - learns nothing of whom it speaks to, and a log of the session shows
no name of the server. RFC 821 §4.1.1 already said the same of HELO. Test:
`Helo_reply_names_the_server_first`; guards: `Helo_reply_is_a_single_line` (§3.2: "Servers MUST
NOT return the extended EHLO-style response to a HELO command"),
`A_helo_aborts_the_open_transaction` (§4.1.1.1: "a "250 OK" reply to one of them" confirms that
"there is no transaction in progress").

Fixed: the reply to HELO is "250 mx.example Hello client.example" - the server's name first, as
in the first line of the reply to EHLO, and one line still.

### S-63
**Closed** in [Vanaheimr/Hermod#383](https://github.com/Vanaheimr/Hermod/pull/383) (`271cb978`). **A command line that is too long was answered with 5.5.6** (`SMTPSession.cs:165`:
`500 5.5.6 Line too long`). X.5.6 is RFC 4954's "Authentication Exchange line is too long"
(§6): "This enhanced status code SHOULD be returned when the server fails the AUTH command due to
the client sending a [BASE64] response which is longer than the maximum buffer size available
for the currently selected SASL mechanism." The same code for a command line outside any AUTH
exchange tells the client that its authentication failed, when it did not authenticate at all.
RFC 5321 §4.2.2: "500 Syntax error, command unrecognized (This may include errors such as
command line too long)"; RFC 3463 §3.6: "X.5.2 Syntax error - A mail transaction protocol
command was issued which could not be interpreted". The server's own AUTH exchange keeps 5.5.6
(`SMTPSession.cs:157`), as it should. Test:
`An_overlong_command_line_is_a_syntax_error_not_an_authentication_one`; the AUTH case:
`A_line_too_long_in_the_exchange_fails_the_AUTH_command` (Auth.Tests).

Fixed: a command line over the limit is answered with "500 5.5.2 Line too long"; a line over
the limit inside an AUTH exchange keeps 5.5.6.

### S-64
**Closed** in [Vanaheimr/Hermod#430](https://github.com/Vanaheimr/Hermod/pull/430) (`19e1a306`). **A command line of 1023 to 1036 characters was refused** (`SMTPServerConfig.cs:121`:
`MaxCommandLineLength` is 1024 by default; `SMTPSession.cs:147`: a line longer, with its CR LF, is
"500 5.5.2 Line too long"). RFC 3461 §5.4: "A conforming MTA MUST be able to accept SMTP
command-lines which are at least 1036 characters long" - "(530 characters for the ORCPT and
NOTIFY parameters of the RCPT command, in addition to the 512 characters required by [1])"; and
"If other SMTP extensions are supported by the MTA, the MTA MUST be able to accept a command-line
large enough for each SMTP command and any combination of ESMTP parameters which may be used with
that command." The server advertises DSN; a NOOP line of 1036 octets with its CR LF is answered
`500 5.5.2 Line too long`. Test (`DsnParameterTests.Limits`):
`A_command_line_of_1036_characters_is_accepted`; guard:
`The_DSN_parameters_of_their_minimum_sizes_are_accepted` - ENVID of 100 characters, NOTIFY of
28, ORCPT of 500 (§5.4 (a) to (c)).

Fixed: `MaxCommandLineLength` is 2048 by default - an RCPT with an ORCPT of 500 and a NOTIFY of
28, and a MAIL with SIZE, BODY, AUTH, an ENVID of 100, RET, SMTPUTF8, MT-PRIORITY and REQUIRETLS,
each on one line. The fixture of the suite takes that default now rather than 1024 of its own,
so the test measures the server's limit.

### S-65
**Closed** in [Vanaheimr/Hermod#430](https://github.com/Vanaheimr/Hermod/pull/430) (`19e1a306`). **An ENVID or ORCPT that stood for characters it may not have was taken**
(`ESMTPParameters.cs:70`: the xtext of RFC 3461 §4 - any "+" and two hex digits is a hexchar;
`:175`: ENVID is checked against it, `:249`: the address of ORCPT too; neither is decoded).
RFC 3461 §4.4: "the value of the ENVID parameter prior to encoding as "xtext" MUST consist
entirely of printable (graphic and white space) characters from the US-ASCII [4] repertoire";
§4.2 the same of "the value of the original recipient address". §5.1 (a): "if the associated
esmtp-value is not valid (i.e., contains illegal characters), ... the server MUST issue the
reply-code 501"; (b), for ORCPT: "the server SHOULD issue the response "501 syntax error in
parameter"". `MAIL FROM:<sender@client.example> ENVID=a+0D+0Ab` - CR LF -, `ENVID=a+00b` - a
NUL - and `ENVID=caf+C3+A9` - octets beyond US-ASCII - are answered `250`, and so is an ORCPT
that stands for CR LF or a NUL. What they stand for goes into the DSN of the message
(`DsnGenerator.cs:293`, `:306`): the line break as a space (`:450`), the NUL and the 8-bit
octets as they are, in a message/delivery-status that is 7bit. Tests
(`DsnParameterTests.Limits`): `An_ENVID_that_stands_for_characters_it_may_not_have_is_refused` -
CR LF, NUL, beyond US-ASCII; `An_ORCPT_that_stands_for_characters_it_may_not_have_is_refused` -
CR LF, NUL; guard: `Printable_characters_encoded_as_hexchar_are_accepted` - a space and a "+" in
an ENVID, a "+" in an ORCPT.

Fixed: an ENVID that stands for anything but graphic US-ASCII, the space and the tab is answered
"501 5.5.4 Invalid ENVID value"; an ORCPT that stands for a control character - C0, DEL, C1 - or
for octets that are no UTF-8 is answered "501 5.5.4 Invalid ORCPT value". An ORCPT that stands
for well-formed UTF-8 is still taken: Postfix writes the "rfc822" type and the xtext of the
UTF-8 octets for a UTF-8 original recipient (`ORCPT=rfc822;j+C3+B6ran@hermod.test`, as
`A_UTF8_recipient_reaches_the_next_hop_through_Postfix` shows), RFC 6533 §3 asks a server that
offers SMTPUTF8 and DSN to accept a UTF-8 address in an ORCPT, and the 501 of §5.1 (b) is a
SHOULD.

### S-66
**Closed** in [Vanaheimr/Hermod#437](https://github.com/Vanaheimr/Hermod/pull/437) (`a6e289fd`). **An address literal was written into Authentication-Results as a bare pvalue**
(`SMTPSession.cs:1431`: the domain of the reverse-path, `:1559`: the domain of From:, are taken
as they are; `:1885`: `smtp.mailfrom={senderDomain}`, `:1891`: `header.from={fromDomain}`). RFC
8601 §2.2: "pvalue = [CFWS] ( value / [ [ local-part ] "@" ] domain-name ) [CFWS]" - "The "value"
is as defined in Section 5.1 of [MIME]", a token or a quoted-string, whose tspecials "[" and "]"
"Must be in quoted-string"; "The "domain-name" is as defined in Section 3.5 of [DKIM]", there
"excluding address-literal". `MAIL FROM:<news@[127.0.0.1]>` gives `spf=none
smtp.mailfrom=[127.0.0.1]`, and `From: <ceo@[127.0.0.1]>` gives `dmarc=none
header.from=[127.0.0.1]` - neither a token nor a domain-name, and no quoted-string. SPF has
nothing to say of an address literal ("is not a multi-label domain name", RFC 7208 §4.3: "none"),
and DMARC no author domain to evaluate; the result is right, the field around it is not one a
parser of RFC 8601 reads. Tests (`MessageAuthenticationTests.Pvalues`):
`An_address_literal_in_the_reverse_path_is_no_bare_pvalue`,
`An_address_literal_in_From_is_no_bare_pvalue`; guard:
`The_Authentication_Results_of_a_signed_message_fit_the_grammar` - SPF pass, an aligned
signature, a DMARC policy and its comment. `The_grammar_of_RFC_8601_reads_what_it_should` is the
guard of the grammar the tests read the field with.

Fixed: a domain goes into the field as a pvalue only where it is a Domain of RFC 5321 §4.1.2 -
a domain-name, in U-labels too, or a single label, which is a token -; an address literal is
none, and its propspec is left out: `spf=none` and `dmarc=none` stand without smtp.mailfrom and
header.from. §2.2: "If the value portion of a "pvalue" construction identifies something
intended to be an email identity, then it MUST use the right-hand portion of that ABNF
definition" - a quoted-string would not do.

### S-67
**Closed** in [Vanaheimr/Hermod#437](https://github.com/Vanaheimr/Hermod/pull/437) (`a6e289fd`). **The d= of a signature that did not verify was written as header.d as it was**
(`DNSVerifications/DNSVerifier.cs:1545`: a tag value is whatever lies between "=" and ";", its
inner white space kept; `:1173`: d= is taken from there for the field, `:1189` also of a
signature that failed; `SMTPSession.cs:1895`: `header.d={v.DkimDomain}`). RFC 6376 §3.5:
"sig-d-tag = %x64 [FWS] "=" [FWS] domain-name"; §6.1.1: "Implementers MUST meticulously validate
the format and values in the DKIM-Signature header field; any inconsistency or unexpected values
MUST cause the header field to be completely ignored" - the result is `permerror`, as it should
be, but its d= still goes into the field. RFC 8601 §2.7.1: header.d "refers to the content of
the "d" (signing domain) tag", and §2.2 has a pvalue be a token, a quoted-string or a
domain-name. A tag value may hold white space, "(" and DQUOTE (RFC 6376 §3.2: VALCHAR is
%x21-3A / %x3C-7E). A signature with `d=evil.example dkim=pass header.d=bank.example` gives
`dkim=permerror header.d=evil.example dkim=pass header.d=bank.example`: whoever reads the field
loosely reads a DKIM pass for bank.example, which the sender wrote itself; RFC 8601 §7.1 knows
the danger of "false conclusions based on forged header fields". `d=evil.example(` opens a
comment that never ends and takes the rest of the field with it - `dmarc=none
header.from=bank.example` included -, `d=evil.example"` a quoted-string. The same d= goes into
the Authentication-Results of a failure report (`Reporting/DmarcReportService.cs:305`). Tests
(`MessageAuthenticationTests.Pvalues`): `A_d_tag_that_is_no_domain_name_stays_out_of_the_grammar`
- white space and a second result, "(", DQUOTE; guard:
`A_signature_that_does_not_verify_is_named_by_its_signing_domain` - a d= that is a domain-name is
still header.d of a signature that does not verify.

Fixed: a d= that is no domain-name is not written as header.d - the result, `dkim=permerror`,
stands without it, and the rest of the field is the server's. A d= that is one is still
header.d, of a signature that does not verify too; the failure report's header.d is held to the
same.

### S-68
**Closed** in [Vanaheimr/Hermod#444](https://github.com/Vanaheimr/Hermod/pull/444) (`0cb1d9d9`). **A local part that is no Dot-string was taken in MAIL and RCPT** (`SmtpPath.cs:146`:
the mailbox is what lies between "<" and ">", and of it only a domain in brackets is read, since
S-59). RFC 5321 §4.1.2: `Mailbox = Local-part "@" ( Domain / address-literal )`, `Local-part =
Dot-string / Quoted-string`, `Dot-string = Atom *("."  Atom)`, `Atom = 1*atext`, and atext is
that of RFC 5322 §3.2.3 - letters, digits and ``!#$%&'*+-/=?^_`{|}~``. `RCPT TO:<a..b@hermod.test>`,
`<.alice@hermod.test>`, `<alice.@hermod.test>`, `<john doe@hermod.test>` and `<a,b@hermod.test>`
are 250, and so is `MAIL FROM:<a..b@client.example>`: the message is stored for a recipient that
no mailbox of this grammar is, or is relayed to one, and its bounces go to a sender that is none.
501 answers a syntax error in an argument (§4.2.2), 553 a mailbox "syntax incorrect". Test:
`A_local_part_that_is_no_dot_string_is_refused`, six cases; guard:
`A_local_part_that_is_a_dot_string_or_a_quoted_string_is_accepted` - `first.last`, every atext
special, `"a..b"` quoted, and a reverse-path of two atoms.

Fixed: the new `SmtpPath.IsMailbox` reads the local part with the grammar - a Dot-string of
atext, or a Quoted-string of qtextSMTP and quoted-pairSMTP, with the UTF8-non-ascii RFC 6531 §3.3
adds to both, which SMTPUTF8 still decides on. A path whose local part is neither is 501 5.5.4.

### S-69
**Closed** in [Vanaheimr/Hermod#444](https://github.com/Vanaheimr/Hermod/pull/444) (`0cb1d9d9`). **A domain that is no Domain was taken in MAIL and RCPT** (`SmtpPath.cs:141` to `:146`:
the domain is read only when it holds a bracket; `SMTPSession.cs:958`, `:978`: what follows the
"@" is the recipient's domain, local or relayed, whatever it is). RFC 5321 §4.1.2: `Domain =
sub-domain *("." sub-domain)`, `sub-domain = Let-dig [Ldh-str]`, `Let-dig = ALPHA / DIGIT`,
`Ldh-str = *( ALPHA / DIGIT / "-" ) Let-dig`; §4.1.1.3: `"RCPT TO:" ( "<Postmaster@" Domain ">" /
"<Postmaster>" / Forward-path )` - only the postmaster goes without a domain.
`RCPT TO:<bob@elsewhere..example>`, `<bob@-elsewhere.example>`, `<bob@elsewhere-.example>`,
`<bob@else_where.example>`, `<bob@>` and `<bob>` are 250, and so is
`MAIL FROM:<sender@client..example>`: the relay queues the message for a host no name of this
grammar names, and bounces it afterwards. 501 answers a syntax error in an argument (§4.2.2), 553
a mailbox "syntax incorrect". Test: `A_path_with_no_domain_is_refused`, seven cases; guard:
`A_path_with_a_domain_is_accepted` - a hyphen and a digit inside a label, a label that begins
with a digit, `<Postmaster>`, and a reverse-path.

Fixed: a domain is read in A-labels as sub-domains of letters, digits and hyphens, a hyphen at
neither end - a U-label is one when it has an A-label -, and a domain in brackets as an address
literal, as since S-59. A path that is no mailbox is 501 5.5.4, except "<>" in MAIL and
"<Postmaster>" in RCPT. A final dot makes no Domain either: `<bob@intranet.>` is 501 now, before
RFC 6409 §4.2 asks whether the domain is fully qualified.

### S-70
**Closed** in [Vanaheimr/Hermod#458](https://github.com/Vanaheimr/Hermod/pull/458) (`1b645306`). **The name the reverse DNS gave the client's address went into the Received line as it
was** (`SMTP/SMTPSession.cs:1944`: the name of the PTR record, or "unknown", and `:1952`: put
between "(" and the address literal; `SMTP/DNSVerifications/DNSVerifier.cs:1045`: the target of the
PTR record, its trailing dot cut; `DNS/Helpers/DNSTools.cs:255`, `DNS/DNSServiceName.cs:318`: a
label read from the wire as UTF-8, with only "\" and "." escaped). RFC 5321 §4.4:
`TCP-info = address-literal / ( Domain FWS address-literal )`, "Information derived by server from
TCP connection not client EHLO"; §4.1.2: `Domain = sub-domain *("." sub-domain)`, of letters,
digits and hyphens. RFC 2181 §11: "Those restrictions aside, any binary string whatever can be used
as the label of any resource record" - and the PTR record of an address is written by whoever owns
the address, the client's own. One with the target `mail` CR LF `X-Injected: yes.client.example`
made the Received line `Received: from client.example (mail` and a field of its own,
`X-Injected: yes.client.example [127.0.0.21]) by mx.hermod.test ...`, in every message from that
address - below the server's own Authentication-Results, above the message's own header: an
Authentication-Results of the server's authserv-id, a spam verdict, whatever the client wants the
mailbox to read as written by this server (RFC 5322 §2.2: header fields "are lines beginning with
a field name, followed by a colon"). A bare LF did the same; a space, a parenthesis and an
underscore (`mail_1.client.example`) made a TCP-info that is no `Domain FWS address-literal`. The
check the server makes of the EHLO name since S-30 - a name that is no Domain is no From-domain -
it does not make of the reverse name. Test (`ReceivedReverseNameTests`, the clients connecting
from addresses of the loopback network, each with its PTR record):
`The_Received_line_takes_no_reverse_name_that_is_no_Domain` - CR LF and a header field, a space, a
parenthesis, an underscore, a bare LF; guard: `The_Received_line_names_the_client_by_its_reverse_name`
- `mail.client.example`, `mail-1.sub.client.example`.

Fixed: the server takes the reverse name into the Received line only if it is a Domain - labels
of letters, digits and hyphens, checked to the end of the name, a final line feed too - and writes
"unknown" otherwise, as it does when there is no PTR record.

### S-71
**Closed** in [Vanaheimr/Hermod#498](https://github.com/Vanaheimr/Hermod/pull/498) (`f459b89a`). **SASLprep took an LCat character for a letter** (`SaslPrep.cs:95`: an LCat character
is one of the general categories of letters and spacing marks that is not in table D.1, and
`:157`: a string with a RandALCat character is refused when it has one). RFC 4013 §2.4: "This
profile specifies checking bidirectional strings as described in [StringPrep, Section 6]"; RFC
3454 §6: "an "LCat character" is a character that has Unicode bidirectional category "L"", and
"If a string contains any RandALCat character, the string MUST NOT contain any LCat character";
table D.2 "lists all the characters that belong to Unicode bidirectonal category "L"", "derived
from [Unicode3.2]". Category "L" is not the letters: it has the digits, the punctuation and the
signs of the scripts written left to right - DEVANAGARI DIGIT ZERO, THAI DIGIT ONE, ARMENIAN FULL
STOP - and not every letter: MODIFIER LETTER PRIME and CARON are "ON". So `SaslPrep.Prepare`
passed alef, DEVANAGARI DIGIT ZERO, alef, which SASLprep refuses, and refused alef, MODIFIER
LETTER PRIME, alef, which SASLprep leaves as it is. SCRAM's Normalize(password) (RFC 5802 §2.2)
then hashed such a password as it was, not prepared: alef, prime, SOFT HYPHEN, alef was hashed
with its soft hyphen, and a client that proves it knows the prepared alef, prime, alef - the
soft hyphen mapped to nothing (RFC 4013 §2.1) - was refused with 535. The server's
`ScramCredentialGenerator` and `FileUserStore` and the submission client's `ScramSha256Client`
all go through it. The expected values were checked against Python's `stringprep` module, made
of the tables of RFC 3454. Tests: `SASLprep_reads_LCat_as_the_bidirectional_category_L`
(SaslPrepTests) - five cases; `A_Hebrew_password_with_a_modifier_letter_prime_is_prepared_as_SASLprep_has_it`
(ScramTests). Guards: the same test - aleph 1 beh of RFC 3454 §6, a Latin letter among Hebrew,
two Hebrew letters; the seven examples of RFC 4013 §3
(`SASLprep_does_with_the_examples_of_RFC_4013_what_RFC_4013_says`); and
`A_Hebrew_password_with_a_digit_is_prepared_as_SASLprep_has_it` (ScramTests).

Fixed: `SaslPrep` has table D.2 itself now - its 360 ranges, checked code point by code point
against Python's `stringprep` - and an LCat character is one in that table, not one of a
general category. Alef, Devanagari zero, alef is refused, alef, prime, alef stays as it is, and
a SCRAM password with a prime and a soft hyphen is hashed prepared.

### S-72
**Closed** in [Vanaheimr/Hermod#500](https://github.com/Vanaheimr/Hermod/pull/500) (`dc7e5a31`). **The SCRAM user name was looked up as the client sent it** (`ScramSha256AuthHandler.cs:136`:
the name is the decoded saslname, and `:163`: it goes to the user store as it is). RFC 5802
§5.1, n: "Before sending the username to the server, the client SHOULD prepare the username
using the "SASLprep" profile [RFC4013]", and "Upon receipt of the username by the server, the
server MUST either prepare it using the "SASLprep" profile [RFC4013] of the "stringprep"
algorithm [RFC3454] treating it as a query string (i.e., unassigned Unicode codepoints are
allowed) or otherwise be prepared to do SASLprep-aware string comparisons and/or index lookups".
The client's preparation is a SHOULD, the server's a MUST: a client that sends `ju` and a
COMBINING DIAERESIS `rgen` - as a system that writes Unicode decomposed has it - names the
account `jürgen`, and RFC 4013 §3's `I` SOFT HYPHEN `X` and ROMAN NUMERAL NINE name `IX`. Hermod
asked its user store for the name as it came, found no account, went on with made-up
credentials, and answered the right password with 535. The password has been prepared since S-26;
the name was not. (PLAIN hands its authcid to the user store as it came as well; RFC 4616 §2 only
RECOMMENDs SASLprep there, and the comparison is the store's - no test.) Tests:
`A_user_name_is_prepared_with_SASLprep` (ScramTests) - three cases. Guards:
`A_prepared_user_name_is_authenticated` - `jürgen` and `IX` sent as they are.

Fixed: the SCRAM user name is prepared with SASLprep as a query string before it goes to the
user store, and a name SASLprep refuses, or one that is empty once prepared, ends the exchange;
an authorization identity is prepared the same way before it is compared. The AuthMessage keeps
the name as it was received, as RFC 5802 §5.1 has it. `ju` and a combining diaeresis `rgen`,
`I` SOFT HYPHEN `X` and ROMAN NUMERAL NINE sign in now.

### S-73
**Closed** in [Vanaheimr/Hermod#500](https://github.com/Vanaheimr/Hermod/pull/500) (`dc7e5a31`). **A PLAIN message with a third NUL signed in** (`PlainAuthHandler.cs:51`: the message is
split at every NUL, `:53`: fewer than three parts are refused, and `:61`: the password is the third
part, whatever follows). RFC 4616 §2: `message = [authzid] UTF8NUL authcid UTF8NUL passwd`,
`passwd = 1*SAFE`, SAFE is "any UTF-8 encoded Unicode character except NUL", and "the NUL (U+0000)
character MUST NOT appear in authzid, authcid, or passwd productions". So `\0alice\0` her password
`\0tail` is no PLAIN message - and Hermod signed alice in with it: the password was checked up to
the third NUL, and what came after it, a tail or a whole second message, was dropped without a
word. A password is all of what follows the second NUL, or the message is malformed. Tests:
`A_PLAIN_message_with_a_third_NUL_is_refused` (PlainIdentityTests) - three cases: a NUL at the
end, a NUL and more, a second message after the first. Guards: `A_PLAIN_message_of_three_parts_signs_in`
and `A_password_of_any_characters_but_NUL_signs_in` - a space, `:`, `,`, `=` and an `ä` are all of
them the password.

Fixed: a PLAIN message is exactly three parts; one with a third NUL, whatever follows it, is
refused with 535 like one with too few.

### S-74
**Closed** in [Vanaheimr/Hermod#501](https://github.com/Vanaheimr/Hermod/pull/501) (`61a999b3`). **AUTH LOGIN was answered with an empty challenge** (`SmtpAuthManager.cs:89`: every
mechanism starts with the challenge "", `SMTPSession.cs:548`: which goes out as `334 `; and
`LoginAuthHandler.cs:52`: the "Username:" prompt is sent only for a response that is empty - one
the handler never gets before the first line of the client). draft-murchison-sasl-login §2.2:
"The server issues the string "User Name" in challenge, and receives a client response", and
"There is at least one widely deployed client which requires that the challenge strings
transmitted by the server be "Username:" and "Password:" respectively". RFC 4954 §4: "A server
challenge is sent as a 334 reply with the text part containing the [BASE64] encoded string
supplied by the SASL mechanism". An empty challenge is for the other kind of mechanism - RFC
4422 §3: "Where the mechanism specifies that the first data sent in the exchange is from the
client to the server and this field is unavailable or unused, the client request is followed by
an empty challenge", as with PLAIN, SCRAM-SHA-256 and EXTERNAL. LOGIN is not one of them: the
server asks first. Hermod sent `334 ` with nothing after it, and asked for the password with
"Password:" after the user name had come - a client that waits for "Username:" before it sends
the name waits on. Tests: `AUTH_LOGIN_asks_for_the_user_name` (AuthTests). Guards:
`AUTH_LOGIN_asks_for_the_password` - "Password:" comes as it should. (A LOGIN initial response,
`AUTH LOGIN` and the user name on one line, is taken as the name; RFC 4954 §4 has a server
reject an initial response "with a SASL mechanism in which the client does not begin the
authentication exchange" with 501, but deployed servers take it for LOGIN - no test.)

Fixed: a mechanism in which the server begins has a first challenge of its own, and LOGIN's is
"Username:"; AUTH LOGIN is answered with it. PLAIN, SCRAM-SHA-256 and EXTERNAL keep the empty
challenge. The response to "Username:" is the user name, an empty one too.

### S-75
**Closed** in [Vanaheimr/Hermod#502](https://github.com/Vanaheimr/Hermod/pull/502) (`5f65b962`). **An empty response to the empty challenge was answered with another empty challenge**
(`PlainAuthHandler.cs:40` and `ScramSha256AuthHandler.cs:79`: an empty response is taken for "no
response yet", and `:43`, `:82` answer it with the challenge ""). RFC 4422 §3: an exchange is a
request "followed by one or more pairs of challenges from the server and responses from the
client, followed by a message from the server indicating the outcome of the authentication
exchange"; RFC 4616 §2: "The mechanism consists of a single message" - `message = [authzid]
UTF8NUL authcid UTF8NUL passwd`, which is never empty -; RFC 5802 §7 has the client-first-message
begin with a gs2-header, and it is never empty either. `AUTH PLAIN`, `334 `, an empty line: the
client has sent its one message, an empty and malformed one, and the next thing is the outcome.
Hermod sent `334 ` again - for every empty line, as long as they came -, and the command the
client sent after it, a NOOP, was read as the response and answered with 535. The same empty
response as an initial response, `AUTH PLAIN =`, is answered with the outcome. Tests:
`An_empty_response_to_the_empty_challenge_ends_the_exchange` (SaslExchangeTests) - PLAIN and
SCRAM-SHA-256. Guards: `An_empty_initial_response_ends_the_exchange` - `AUTH PLAIN =` and `AUTH
SCRAM-SHA-256 =`. (EXTERNAL takes an empty response for the empty authorization identity, as RFC
4422 Appendix A.1 has it; LOGIN, since S-74, for the empty user name.)

Fixed: only a missing response gets the empty challenge. An empty one is the client's message,
and a malformed one: PLAIN finds no three parts in it, SCRAM-SHA-256 no GS2 header, and both
answer 535 5.7.8 - the exchange is over, and the next line is a command again.

### S-76
**Closed** in [Vanaheimr/Hermod#503](https://github.com/Vanaheimr/Hermod/pull/503) (`ef5943a7`). **The submission port took the MAIL of a client that had not authenticated**
(`SMTPSession.cs:730`: MAIL asks nothing about authentication, `:1068` to `:1071`: a RCPT is
taken, "auth check deferred", and `:1110`, `:1258`: DATA and BDAT are refused with 530). RFC 6409
§4.3: "The MSA MUST, by default, issue an error response to the MAIL command if the session has
not been authenticated using [SMTP-AUTH], unless it has already independently established
authentication or authorization (such as being within a protected subnetwork)", and "Reply code
530 [SMTP-AUTH] is used for this purpose". RFC 4954 §6: 530 5.7.0 "SHOULD be returned by any
command other than AUTH, EHLO, HELO, NOOP, RSET, or QUIT when server policy requires
authentication in order to perform the requested action and authentication is not currently in
force". Hermod requires authentication on the submission port (`RequireAuthOnSubmission`, true by
default), and answered an unauthenticated `MAIL FROM` with 250, its RCPTs as for a client that
had signed in - a local recipient 250, one that is not 550 -, and refused only DATA: the client
learns that it should have authenticated after the whole envelope, and one that has not learns
which recipients the server has. No message was taken. Tests:
`An_unauthenticated_MAIL_on_the_submission_port_is_530` (AuthTests). Guards:
`An_authenticated_MAIL_on_the_submission_port_is_250`, and `Unauthenticated_submission_is_530` -
no message is taken, whether the 530 answers MAIL or DATA. (RFC 6409 §6.4 lets an MSA take mail
to the postmaster with "a reduced degree of authentication" - a MAY Hermod does not use.)

Fixed: with `RequireAuthOnSubmission`, MAIL on the submission port is refused with 530 5.7.0
until the client has authenticated; RCPT and DATA after it are out of sequence (503). The
deferred check at RCPT is gone, and DATA and BDAT keep theirs behind the one at MAIL.

### S-77
**Closed** in [Vanaheimr/Hermod#504](https://github.com/Vanaheimr/Hermod/pull/504) (`0abee939`). **A response the line reader refuses left the AUTH exchange open**
(`SMTPSession.cs:181` to `:191`: a line with a bare CR or LF, `:197` to `:207`: a line that is
no UTF-8 - both answered with 500 and `continue`, before `:218` hands a line of the exchange to
the SASL mechanism, and without ending the exchange). RFC 4954 §4: "If the server cannot
[BASE64] decode any client response, it MUST reject the AUTH command with a 501 reply (and an
enhanced status code of 5.5.2)"; a bare CR or LF is no line ending (RFC 5321 §2.3.8: "Conforming
implementations MUST NOT recognize or generate any other character or character sequence as a
line terminator"), so it, like an octet such as FF, is a character of the response, and none of
them is in the base64 alphabet. Hermod answered such a response with 500 5.5.2 - a final reply to
the AUTH command for the client - and stayed in the exchange: the next line, `NOOP` in the test,
was taken for the client's response, decoded as base64, and answered 535. A line too long in the
exchange (`:153`, S-39) and a cancelled exchange already end it. Tests:
`A_response_the_line_reader_refuses_ends_the_exchange` (SaslExchangeTests; a bare LF, a bare CR,
an octet that is no UTF-8). Guard: `An_AUTH_command_with_a_bare_LF_begins_no_exchange` - outside
an exchange, such a line stays a refused command line.

Fixed: in the AUTH exchange, a line with a bare CR or LF or with an octet that is no UTF-8
gets the answer of any response that does not decode - 501 5.5.2, a failed attempt -, and
the AUTH command is over: the next line is a command again.

### S-78
**Closed** in [Vanaheimr/Hermod#505](https://github.com/Vanaheimr/Hermod/pull/505) (`89338c9c`). **An AUTH parameter that stood for no mailbox was taken** (`ESMTPParameters.cs:247` to
`:250`: the value of AUTH is "<>" or any xtext, and what the xtext stands for is not looked at;
`SMTPSession.cs` does nothing with the parameter after that). RFC 4954 §8: `auth-param = "AUTH="
xtext`, and "The decoded form of the xtext MUST be either a <mailbox> or the two characters
"<>""; RFC 5321 §4.2.2: 501 is "Syntax error in parameters or arguments". Hermod answered
`AUTH=nobody` - a name without a domain -, `AUTH=alice+40` (`alice@`), `AUTH=+40hermod.test`
(`@hermod.test`) and `AUTH=alice+0D+0A+40hermod.test` (CR LF in the local part) with 250, and
dropped the parameter: the client believes the server took the submitter it named. The same
gap S-65 closed for ENVID and ORCPT - the xtext checked, not what it stands for. Tests:
`An_AUTH_parameter_that_stands_for_no_mailbox_is_refused` (AuthTests) - four cases. Guards:
`An_AUTH_parameter_that_stands_for_a_mailbox_or_none_is_accepted` - a mailbox, one with its "@"
as hexchar, one with a quoted local part with a space, and "<>" as hexchars.

Fixed: the xtext of AUTH is decoded and read as UTF-8, and the value is taken only when it
stands for "<>" or for a Mailbox of RFC 5321 §4.1.2 - the check the paths of MAIL and RCPT
get; anything else, and octets that are no UTF-8, is 501 5.5.4 "Invalid AUTH value".

### S-79
**Closed** in [Vanaheimr/Hermod#506](https://github.com/Vanaheimr/Hermod/pull/506) (`92177b72`). **"SIZE 0" announced no limit, and every message was over it** (`SMTPServerConfig.cs:104`:
`MaxMessageSize`, an `Int32` that nothing says the meaning of 0 of; `SMTPSession.cs:445`: EHLO
announces `SIZE {config.MaxMessageSize}`; `:843`, `:1209` and `:1284`: a declared size, the
octets of DATA and those of BDAT are refused once they are more than `MaxMessageSize`). RFC 1870
§3 (3): `size-param ::= [1*DIGIT]`, and "A parameter value of 0 (zero) indicates that no fixed
maximum message size is in force"; §4: a message "larger than this limit will be rejected with a
permanent failure (552) reply code"; §6.1: 552 is for a declared size "larger than the server's
fixed maximum message size". With a `MaxMessageSize` of 0 Hermod announced "SIZE 0" and then
answered `MAIL FROM:<sender@client.example> SIZE=10240` with 552, and a message of 10 KB with
552 after the end of data and after `BDAT ... LAST`: the client was told there is no limit, and
nothing it sent fitted. Tests: `After_SIZE_0_a_declared_size_is_taken`,
`After_SIZE_0_a_message_by_DATA_is_taken`, `After_SIZE_0_a_message_by_BDAT_is_taken`
(SizeExtensionTests, fixture `SizeZeroTests`). Guard: `A_maximum_of_0_is_announced_as_SIZE_0`.

Fixed: a MaxMessageSize of 0 or less is no fixed maximum - announced as "SIZE 0", and neither
a declared size nor the octets of DATA or BDAT are refused for being more than it. What one
session can hold at all (a message is decoded into one string, about 1 GiB) still bounds a
message: beyond it, 552 "5.3.4 Message too big for system" (RFC 1870 §5, "may be an
implementation artifact"), at MAIL already. A fixed maximum keeps its 552s.

### S-80
**Closed** in [Vanaheimr/Hermod#507](https://github.com/Vanaheimr/Hermod/pull/507) (`55de3c9f`). **A 451 at the end of data, and a copy delivered all the same**
(`SMTPSession.cs:1717`: the local recipients are stored in groups of the same ORCPT, each copy
with its own Original-Recipient field, one `StoreAsync` after the other; `:1740`: a store that
throws is answered with "451 4.3.0 Requested action aborted: local error in processing", and
the comment at `:1693` has it that "a retry duplicates nothing" - the copies stored before the
one that failed stay stored). RFC 5321 §4.2.5: "When an SMTP server returns a temporary error
status (4yz) code after the DATA command is completed with <CRLF>.<CRLF>, it MUST NOT make a
subsequent attempt to deliver that message. The SMTP client retains responsibility for the
delivery of that message"; with 2yz the server "accepts responsibility" for delivering it and
for retrying it. RFC 8098 §2.3: "if the ORCPT information is available, the delivering MTA
SHOULD insert an Original-Recipient header field at the beginning of the message" - which is
why the recipients get a copy each. A message to alice (`ORCPT=rfc822;...-first@client.example`)
and to the postmaster (`ORCPT=rfc822;...-second@client.example`), whose second copy the store
failed for, was answered with 451 - and alice's copy was in her mailbox. The client, which
retains the message, sends it again to both; alice gets it twice, and once more for every
further failure. Test: `A_store_that_fails_for_one_copy_leaves_none_delivered_behind_a_451`
(RecipientValidationTests). Guard: `Recipients_with_ORCPTs_of_their_own_get_a_copy_each`.

Fixed: a store that fails after a copy is stored takes the message - 250 - and the copies
not stored go to the queue, one per domain, each with its Original-Recipient field, for the
queue's local delivery to store later or give up on and report (RFC 5321 §6.1). A store that
fails for the first copy has stored nothing and stays a 451; so does one on a server without
a queue, which has nowhere to keep the rest.

### S-81
**Closed** in [Vanaheimr/Hermod#508](https://github.com/Vanaheimr/Hermod/pull/508) (`7fa16d28`). **A relay queue that fails: no reply, and what came before it delivered**
(`SMTPSession.cs:1832`: the remote recipients are queued a copy per domain, one
`mailQueue.EnqueueAsync` after the other, `:1838`, after the local copies are stored; nothing
catches what the queue throws, and the exception leaves `HandleDataAsync` for the session's
own catch, `:268`, which logs "Session error" and closes the connection - no reply to the end of
data at all, where a store that fails is answered with 451, `:1783`). RFC 5321 §3.8: "An SMTP
server MUST NOT intentionally close the connection under normal operational circumstances (see
Section 7.8) except" after QUIT, after a 421, or after a timeout; and "SMTP clients that
experience a connection close [...] SHOULD, to maintain the robustness of the mail system, treat
the mail transaction as if a 451 response had been received". RFC 5321 §4.2.5: after a 4yz at
the end of data the server "MUST NOT make a subsequent attempt to deliver that message. The SMTP
client retains responsibility for the delivery of that message". A queue that failed for a
message to `bob@first.example` closed the connection instead of answering. One that failed for
the second of two domains (`bob@first.example`, `carol@second.example`) left the copy for the
first in the queue, to be relayed; one that failed for `carol@second.example` after the copy for
`bob@hermod.test` was stored left bob's copy in his mailbox - and the client, for which the
transaction failed, sends the message again, to both, and bob gets it twice. Tests:
`A_queue_that_fails_is_answered_as_a_transient_failure`,
`A_queue_that_fails_for_the_second_domain_leaves_none_queued_behind_a_failure`,
`A_queue_that_fails_after_the_local_copy_is_stored_leaves_none_delivered_behind_a_failure`
(QueueFailureTests; the test queue gets `FailWhen`). Guard:
`A_message_to_two_domains_is_queued_once_for_each`.

Fixed: the copies for the relay are queued before the local ones are stored - a copy in
the queue can be taken back, one in a mailbox cannot. A queue that fails is a 451, as a
store that fails is, and the session goes on; the copies of the transaction queued by then
are taken back out of the queue, as far as it lets them (one it has begun to deliver may go
out still). A store that fails after a copy is queued for the relay takes the message, 250,
and queues the local copies not stored (as in S-80). A queue that fails for the "delivered"
report of a message stored already loses the report, logged, and answers 250.

### S-82
**Closed** in [Vanaheimr/Hermod#509](https://github.com/Vanaheimr/Hermod/pull/509) (`b17e0f0f`). **An EHLO argument in brackets that is no address literal, in the Received field**
(`SMTPSession.cs:2276`, `IsHeloArgument`, and `:2280`, `HeloArgument`: an argument in brackets is
taken when it is "[" 1*dcontent "]"; `:2286`, `ExtendedDomain`, reads it the same way, and
`:2159` writes it into the Received field as the From-domain, `from [...] (unknown [address])` -
where a name that is no Domain goes behind `helo=`, `:2161`). RFC 5321 §4.4: `From-domain =
"FROM" FWS Extended-Domain`, `Extended-Domain = Domain / ( Domain FWS "(" TCP-info ")" ) / (
address-literal FWS "(" TCP-info ")" )`; §4.1.3: `IPv4-address-literal = Snum 3("."  Snum)`,
"Snum = 1*3DIGIT ; representing a decimal integer value in the range 0 through 255",
`IPv6-address-literal = "IPv6:" IPv6-addr`, `General-address-literal = Standardized-tag ":"
1*dcontent`, and "Standardized-tag MUST be specified in a Standards-Track RFC and registered with
IANA". `EHLO [999.1.1.1]`, `[1.2.3]`, `[1.2.3.4.5]`, `[foo]`, `[IPv6:1::2::3]`, `[IPv6:gggg::1]`,
`[IPv6:1.2.3.4]` and `[X-tag:something]` are answered 250, and the message of the session goes
with `Received: from [999.1.1.1] (unknown [127.0.0.1])` - a field outside its grammar, which
whoever reads trace fields reads as the client's own word for an address it has not. §4.1.4: to
an EHLO that "is not acceptable to the SMTP server, 501, 500, 502, or 550 failure replies MUST
be returned as appropriate". The paths of MAIL and RCPT read the grammar of §4.1.3 since S-59
(`AddressLiteral.IsValid`); the EHLO does not. Test:
`An_EHLO_argument_that_is_no_address_literal_is_no_From_domain`, eight cases - refused, or not the
From-domain (TraceAndLoopTests). Guard: `An_EHLO_argument_that_is_an_address_literal_is_the_From_domain`
- `[192.0.2.1]`, `[IPv6:2001:db8::1]`, `[IPv6:::ffff:192.0.2.1]`.

Fixed: an HELO or EHLO argument that begins with "[" is an address literal by the grammar
of §4.1.3 (`AddressLiteral.IsValid`, as for MAIL and RCPT), or it is refused with 501 and the
session goes on; the From-domain of the Received field is a Domain or such an address literal
(`IsExtendedDomain`). An argument in brackets with parentheses in it - "[a)b]", dcontent all
the same - is refused with it. Names without brackets are taken as before.

### S-83
**Closed** in [Vanaheimr/Hermod#510](https://github.com/Vanaheimr/Hermod/pull/510) (`5a9f4057`). **A domain that is no U-label, taken for the one a mapping makes of it**
(`SmtpPath.cs:245`, `IsDomain`: a domain of MAIL or RCPT is a Domain when `Idna.ToAscii` of it
is one, label by label; `Idna.cs:37`, `:56`: `ToAscii` is `IdnMapping.GetAscii`, the UTS #46
mapping of user input - fullwidth letters to ASCII, U+3002 and U+FF0E to ".", a SOFT HYPHEN to
nothing, capitals to small letters, all to NFC; `SMTPServerConfig.cs:297`, `IsLocalDomain`,
compares by the same `ToAscii`). RFC 6531 §3.3: `sub-domain =/ U-label`, "imported from RFC
5890, Section 2.3.2.1"; RFC 5890 §2.3.2.1: a U-label "is an IDNA-valid string of Unicode
characters, in Normalization Form C (NFC)", "subject to the constraints about permitted
characters", and "an A-label A1 must be capable of being produced by conversion from a U-label
U1, and that U-label U1 must be capable of being produced by conversion from A-label A1"; RFC
5891 §5.4: "Putative U-labels with any of the following characteristics MUST be rejected prior
to DNS lookup: Labels that are not in NFC", "Labels containing prohibited code points, i.e.,
those that are assigned to the "DISALLOWED" category of the Tables document" - and RFC 5892 has
FULLWIDTH (FF01..FFBE), U+3002, U+00AD and the Latin capitals (00B8..00DE) DISALLOWED. The
mapping is for what a user types (RFC 5891 §5.1: "local matters, to be accomplished prior to
actual invocation of IDNA"; RFC 5895), not for a domain on the wire. With SMTPUTF8, `RCPT
TO:<alice@ｈｅｒｍｏｄ.test>`, `<alice@hermod。test>`, `<alice@hermod．test>`, `<alice@her{U+00AD}mod.test>`
(a SOFT HYPHEN), `<alice@BÜCHER.test>` and `<alice@bu{U+0308}cher.test>` are answered 250, and
the message is delivered to alice of hermod.test or bücher.test - a recipient the client never
named; `MAIL FROM:<news@ｃｌｉｅｎｔ.example>` and `<news@client。example>` are 250 as well. Test:
`A_domain_that_is_no_U_label_is_refused`, eight cases (InternationalizedDomainTests). Guard:
`A_domain_in_U_labels_or_A_labels_is_taken` - `bücher.test`, `straße.test` (a SHARP S, PVALID),
`xn--bcher-kva.test`, `HERMOD.TEST`, and a sender at `bücher.example`.

Fixed: a domain of MAIL or RCPT is read label by label (`SmtpPath.IsDomain`). A label of ASCII
is an LDH label as before; any other label must be a U-label (`Idna.IsULabel`): in NFC, and
the label that its A-label converts back to, with only ASCII capitals lowered, as a domain
is case-insensitive in ASCII (RFC 5321 §2.4). Fullwidth letters, U+3002 and U+FF0E in a
label, a SOFT HYPHEN, `BÜCHER` and a label not in NFC are no domain, and the path is refused
with 501; the session goes on. `bücher.test`, `straße.test` and `München` are taken.

### S-84
**Closed** in [Vanaheimr/Hermod#512](https://github.com/Vanaheimr/Hermod/pull/512) (`f27de783`). **A name with a label of more than 63 octets, taken as a domain** (`SmtpPath.cs:248`,
`IsDomain`, `:254`, `IsLdhLabel`: a label of ASCII is a Domain's when it is LDH, whatever its
length; `SMTPSession.cs:2280`, `IsHeloArgument`, `:2286`, `HeloName`: so is a label of an EHLO
or HELO name; but `SMTPOutboundClient.cs:1331`: the MX lookup of a recipient's domain begins with
`DomainName.Parse` of it, which throws on a label of more than 63 octets - `:1343`, a temporary
error, `:227`, "451 4.4.3 The MX lookup of ... failed; the message is queued"). RFC 5321 §2.3.5:
a domain name has "components ("labels" in DNS terminology, RFC 1035 [2])", and "Only
resolvable, fully-qualified domain names (FQDNs) are permitted when domain names are used in
SMTP"; RFC 1035 §2.3.1: "Labels must be 63 characters or less", §2.3.4: "labels 63 octets or
less". With `d{64}` for 64 times "d": `EHLO d{64}.client.example` and `HELO
d{64}.client.example` are answered 250, `MAIL FROM:<news@d{64}.example>` and
`<news@client.d{64}>` are 250, and so are `RCPT TO:<bob@d{64}.example>` and
`<bob@mx.d{64}.example>` of a client signed in - the message is accepted for delivery and
queued, and the outbound client answers its delivery with "451 4.4.3 The MX lookup of
d{64}.example failed; the message is queued": tried again later, for a domain that no DNS has
and no query can ask for. (`MailAddressParser.cs:159` holds a domain of a header address to
labels of 63 octets.) Test: `A_name_with_a_label_of_more_than_63_octets_is_refused`, six cases
(SizeLimitTests). Guard: `A_name_with_a_label_of_63_octets_is_taken` - the same six, with a
label of 63 octets.

Fixed: a label of ASCII is a Domain's only when it is LDH and of 63 octets or less
(`SmtpPath.MaxLabelOctets`), and so is a label of an EHLO or HELO name (`IsHeloArgument`).
A path whose domain has a label of more than 63 octets is refused with 501, and the
transaction goes on; such an EHLO or HELO name is refused with 501, and the session goes on.
Names and paths with labels of 63 octets are taken.

### S-85
**Closed** in [Vanaheimr/Hermod#516](https://github.com/Vanaheimr/Hermod/pull/516) (`9f6fa42b`). **The postmaster in a quoted form, no postmaster** (`SMTPSession.cs:2348`,
`IsPostmaster`: the local part as the client wrote it, quotes and backslashes and all, compared
with "postmaster" - `:1074`, so the directory, the `IRecipientValidator`, is asked about it, though
`IRecipientValidator.cs:67` has it "never asked about "postmaster"", and `:1117`, so a client a DNS
blocklist names is refused for it). RFC 5321 §4.1.2: "For any purposes that require generating or
comparing Local-parts (e.g., to specific mailbox names), all quoted forms MUST be treated as
equivalent", and the backslash "is a quote character"; §4.5.1: "Any system that includes an SMTP
server supporting mail relaying or delivery MUST support the reserved mailbox "postmaster" as a
case-insensitive local name", and "SMTP systems are expected to make every reasonable effort to
accept mail directed to Postmaster from any other system on the Internet"; RFC 5322 §3.2.4:
"neither the optional CFWS outside of the quote characters nor the quote characters themselves
are part of the quoted-string", and the "\" in any quoted-pair is semantically "invisible".
With a directory that knows alice and no postmaster, `RCPT TO:<"postmaster"@hermod.test>`,
`<"PostMaster"@hermod.test>`, `<"post\master"@hermod.test>` and
`<"\p\o\s\t\m\a\s\t\e\r"@hermod.test>` are answered "550 5.1.1 ... no such mailbox", where
`postmaster@hermod.test` is 250; to a client a DNS blocklist names they are "554 5.7.1 Service
unavailable; client host ... blocked", where `postmaster@hermod.test` is 250 - the one address the
listed client has to ask why it is listed. Tests:
`The_postmaster_in_a_quoted_form_is_accepted_whatever_the_directory_says`, four cases
(RecipientValidationTests), `A_listed_client_still_reaches_the_postmaster_in_a_quoted_form`
(BlocklistTests). Guard: `A_quoted_local_part_that_is_not_the_postmaster_is_asked_about` -
`"post master"`, `"postmaster "` and `"postmaster."` are no postmaster, and 550.

Fixed: the postmaster is known by the local part as the name it is - a Quoted-string without
its DQUOTEs, each quoted-pair the character it quotes (`SmtpPath.UnquotedLocalPartOf`) -,
compared without regard to case. `"postmaster"@`, `"PostMaster"@`, `"post\master"@` and
`"\p\o\s\t\m\a\s\t\e\r"@` are 250 whatever the directory says, the directory is not
asked about them, and a client a DNS blocklist names reaches them; the mailbox is stored as
it was given. A quoted local part that names another mailbox is asked about as before.

### S-86
**Closed** in [Vanaheimr/Hermod#520](https://github.com/Vanaheimr/Hermod/pull/520) (`644f388d`). **A domain literal of the server's own address, not the server's** (`SMTPSession.cs:1041`:
a recipient is local when `config.IsLocalDomain` says so - `SMTPServerConfig.cs:297`, the local
domains configured, or the check that stands for them -, and no address literal is one; so
`:1051` refuses it to a client not signed in, and `:1064` queues it, in a server that relays, to
be sent to the server itself). RFC 1123 §5.2.17: "An SMTP MUST accept and recognize a domain
literal for any of its own IP addresses." RFC 5321 "updates RFC 1123 (replacing the mail transport
materials of RFC 1123)" and does not repeat the sentence; it keeps the literal for what it is for,
§4.1.3: "Sometimes a host is not known to the domain name system and communication (and, in
particular, communication to report and repair the error) is blocked. To bypass this barrier, a
special literal form of the address is allowed as an alternative to a domain name." Postfix
delivers mail for `user@[the.net.work.address]` of its own interfaces locally (postconf(5),
`mydestination`). With the client connected to 127.0.0.1, `RCPT TO:<postmaster@[127.0.0.1]>` and
`<alice@[127.0.0.1]>` are "550 5.7.1 Relay access denied. Authentication required." - the
postmaster at the server's own address, the way to it when its name does not resolve, refused; a
server that relays for every client takes `bob@[127.0.0.1]` with 250 and queues it to be relayed
to [127.0.0.1], the server itself, which would relay it again, until the Received fields end the
loop (RFC 5321 §6.3). Tests: `A_domain_literal_of_the_servers_own_address_is_its_own`, two cases
(OwnAddressLiteralTests), `A_relaying_server_stores_mail_for_its_own_address_literal`
(OwnAddressLiteralRelayTests). Guards:
`A_domain_literal_of_another_host_is_relayed_and_refused_without_authentication` -
`postmaster@[192.0.2.1]` and `alice@[IPv6:2001:db8::1]`, 550 5.7.1 -, and
`A_relaying_server_queues_mail_for_another_hosts_address_literal` - `bob@[192.0.2.1]`, queued, not
stored.

Fixed: a domain literal is local when it names one of the server's own addresses - the one
the client reached it on, or one it is configured to listen on, but for the wildcards
`0.0.0.0` and `::`, which name no host; an IPv4 address and the same one mapped into IPv6
are one address. `postmaster@[127.0.0.1]` and `alice@[127.0.0.1]` are 250 and stored, and a
server that relays stores `bob@[127.0.0.1]` instead of queueing it. Such a recipient is a
local one like any other - the directory is asked about it, but not about the postmaster. A
literal of another host is a relay recipient as before.

### S-87
**Closed** in [Vanaheimr/Hermod#523](https://github.com/Vanaheimr/Hermod/pull/523) (`82b2fd64`). **The postmaster at the server's own name, not the server's** (`SMTPSession.cs:1019`:
`RCPT TO:<Postmaster>` is taken for `postmaster@` `config.Hostname`, and stored for that address;
`:1043`: any other recipient is local when `config.IsLocalDomain` says so - `SMTPServerConfig.cs:299`,
the local domains configured - or when it is at the server's own address, and the server's own name
is neither; so `:1053` refuses `postmaster@` that name to a client not signed in, and `:1066` queues
it, in a server that relays, to be relayed). RFC 5321 §4.5.1: "Any system that includes an SMTP
server supporting mail relaying or delivery MUST support the reserved mailbox "postmaster" as a
case-insensitive local name", and "RCPT commands that specify a mailbox for postmaster at any of the
domains for which the SMTP server provides mail service, as well as the special case of "RCPT
TO:<Postmaster>" (with no domain specification), MUST be supported." The server of the tests names
itself mx.hermod.test - in its greeting, its EHLO reply ("250-mx.hermod.test Hello ..."), its
Received fields, and the `MAILER-DAEMON@mx.hermod.test` its DSNs come from (`DsnGenerator.cs:203`)
- and stores `RCPT TO:<Postmaster>` as a message for `postmaster@mx.hermod.test`: the postmaster
at its own name is its postmaster by its own account. Written out, `RCPT
TO:<postmaster@mx.hermod.test>` - and `<PostMaster@MX.Hermod.Test>` - is "550 5.7.1 Relay access
denied. Authentication required."; a server that relays for every client takes it with 250 and
queues it to be relayed to the MX hosts of mx.hermod.test - the server itself. Its local domains
are hermod.test and localhost. Tests: `The_postmaster_at_the_servers_own_name_is_its_own`, two
cases (OwnHostnamePostmasterTests), `A_relaying_server_stores_mail_for_the_postmaster_at_its_own_name`
(OwnHostnamePostmasterRelayTests). Guards:
`The_postmaster_without_a_domain_and_at_a_local_domain_is_taken` - `<Postmaster>` and
`postmaster@hermod.test`, 250 and stored.

Fixed: the postmaster at the server's own name is local - in any case, in the quoted form,
and with the name in U-labels or A-labels. `postmaster@mx.hermod.test` and
`PostMaster@MX.Hermod.Test` are 250 and stored, and a server that relays stores the message
instead of queueing it; the directory is not asked about it, as it is not about
`<Postmaster>`. Other mailboxes at the server's own name, and the postmaster at a name below
or beside it, are relay recipients as before, unless that name is a local domain.

### S-88
**Closed** in [Vanaheimr/Hermod#530](https://github.com/Vanaheimr/Hermod/pull/530) (`b3c23dcd`). **A submitted message with a Date or a Message-ID of no RFC 5322 syntax, or with two,
went on as it was** (`SMTPSession.cs:1459`: what the server does to a message it takes as the
Message Submission Agent - from a client signed in, with no `IMailSubmission` application -
is to refuse one without a From of fully qualified addresses, and `:1472`, `:1475`: to add a
Date and a Message-ID where `HasField` (`:2229`) finds none; a field that is there is kept,
whatever it holds, and however often it is there). RFC 6409 §8: "Any message forwarded or
delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]"; §8.2:
"The MSA MAY add a 'Date' field to the submitted message, if it lacks it, or correct the 'Date'
field if it does not conform to [MESSAGE-FORMAT] syntax"; §8.3: "The MSA SHOULD add or replace
the 'Message-ID' field, if it lacks it, or it is not valid syntax (as defined by
[MESSAGE-FORMAT])". RFC 5322 §3.6 has orig-date at least once and at most once, message-id at
most once; §3.3: `date-time = [ day-of-week "," ] date time [CFWS]`; §3.6.4: `msg-id = [CFWS]
"<" id-left "@" id-right ">" [CFWS]`. alice, signed in on the submission port, sends a message
for bob@remote.example with `Date: 2026-11-26T10:00:00Z` - the ISO 8601 a script writes -, with
an empty `Date:`, or with two Date fields: 250, and it is queued with them as they are. The same
with `Message-ID: 0f3c2a@client.example` - no angle brackets -, `Message-ID: <0f3c2a>` - no
"@" -, an empty `Message-ID:`, or two Message-ID fields. S-56 and S-57 asked only for a Date and
a Message-ID that were missing. Tests: `A_submitted_message_goes_on_with_one_Date_of_RFC_5322`,
three cases, and `A_submitted_message_goes_on_with_one_Message_ID_of_RFC_5322`, four cases
(SubmissionMessageTests) - refused, or relayed with one field of the syntax. Guards:
`A_Date_and_a_Message_ID_of_RFC_5322_are_kept` - a zone of its own and a comment, no day of the
week and no seconds, a Message-ID of a domain literal, all kept as given;
`A_message_from_another_server_keeps_its_Date_and_Message_ID` - RFC 5321 §6.4, "These changes
MUST NOT be applied by an SMTP server that provides an intermediate relay function": mail from
another server is delivered with the Date and the Message-ID it came with.

Fixed: a submitted message goes on with one Date of RFC 5322 §3.3 and one Message-ID of
§3.6.4. Where it has none, one of no such syntax, or more than one, the fields of that name
are taken out, each with its folded lines, and the server puts its own in their place - the
time it took the message, an identifier at its name; the rest of the message stays as it came.
A Date is checked for its semantic validity too (§3.3: the day of the week, the days of the
month, the time, the zone); the obsolete forms of §4.3 - `GMT`, a two-digit year - are kept.
Mail from other servers, and a message for an `IMailSubmission` application, are untouched.

### S-89
**Closed** in [Vanaheimr/Hermod#531](https://github.com/Vanaheimr/Hermod/pull/531) (`c13fee57`). **A submitted message with a To, Cc, Reply-To or Sender at a single-label domain, or
of no RFC 5322 syntax, went on as it was** (`SMTPSession.cs:1465`: what the server does to a
message it takes as the Message Submission Agent - from a client signed in, with no
`IMailSubmission` application - is to refuse one whose From is not all mailboxes at fully
qualified domains, `HasFullyQualifiedAuthor` (`:2257`), and to add or replace its Date and its
Message-ID; the other address fields are not looked at). RFC 6409 §4.2: "If the MSA examines or
alters the message text in any way, except to add trace header fields [SMTP-MTA], it MUST
ensure that all domains in address header fields are fully qualified"; §5.1: "If the MSA
examines or alters the message text in any way, except to add trace header fields, it SHOULD
reject messages with illegal address syntax in address header fields", with "reply code 554
[...] after end-of-data, if the message contains invalid addresses in the header". RFC 5322
§3.6.2, §3.6.3: `sender = "Sender:" mailbox CRLF`, `reply-to = "Reply-To:" address-list CRLF`,
`to = "To:" address-list CRLF`, `cc = "Cc:" address-list CRLF`. alice, signed in on the
submission port, sends a message for bob@remote.example with `To: <bob@intranet>`, `Cc:
carol@intranet`, `To: <bob@remote.example>, <carol@intranet>`, `Reply-To: <alice@intranet>` or
`Sender: <alice@intranet>`: 250, and it is queued with the single-label domain - which the
receivers cannot reply to. The same with `To: bob@`, `To: <bob@remote.example` - no closing
bracket -, `Cc: carol@remote.example@other.example` or `Reply-To: alice at hermod.test`. S-56
asked for a fully qualified From only. Tests:
`The_address_fields_of_a_submission_are_fully_qualified`, five cases - refused, or relayed with
fully qualified addresses (RFC 5321 §6.4: "Correction of addresses to proper FQDN format") -
and `A_submission_with_an_address_field_of_no_RFC_5322_syntax_is_refused`, four cases
(SubmissionMessageTests). Guards: `Address_fields_of_RFC_5322_go_on_as_they_are` - a display
name with a comma in quotes, an empty group, a group of two, a domain literal, a comment;
`A_message_from_another_server_is_not_refused_for_its_address_fields` - RFC 5321 §3.3: "Server
SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC
2045 [21]) message header section or message body".

Fixed: every address field of a submitted message - From, Sender, Reply-To, To, Cc, Bcc and
the Resent- fields - is parsed by the grammar of RFC 5322 §3.4, with the obsolete forms of
§4.4 and the UTF-8 of RFC 6532, and each of its addresses must be at a fully qualified domain,
as the From's already had to be. A field that is not is `554 5.6.0` at the end of data. A
quoted display name with a comma, a group, an empty group, a domain literal, a comment and an
empty Bcc go on as they are; mail from other servers is not refused for its header.

### S-90
**Closed** in [Vanaheimr/Hermod#533](https://github.com/Vanaheimr/Hermod/pull/533) (`15684b91`). **A submitted message with two From, Sender, Reply-To, To or Cc fields, or with a From
of two mailboxes and no Sender, went on as it was** (`SMTPSession.cs:1465`: what the server
checks of a message it takes as the Message Submission Agent is that every address in the From
is a mailbox at a fully qualified domain, `:1468`, and that every address field is of RFC 5322's
syntax at fully qualified domains, `:1483` - not how often a field is there; one From of one
address at most, `HasOneAuthorAtMost` (`:2296`), it asks only of a client not signed in,
`:1440`). RFC 6409 §8: "Any message forwarded or delivered by the MSA MUST conform to the
requirements of [SMTP-MTA] and [MESSAGE-FORMAT]". RFC 5322 §3.6 has from, sender, reply-to, to
and cc at most once each, and §3.6.2: "If the from field contains more than one mailbox
specification in the mailbox-list, then the sender field, containing the field name "Sender"
and a single mailbox specification, MUST appear in the message." RFC 6409 §8.1: "The MSA MAY add
or replace the 'Sender' field, if the identity of the sender is known and this is not given in
the 'From' field"; §6.3: "Reply code 554 is used for syntactic problems in the data". alice,
signed in on the submission port, sends a message for bob@remote.example with two From fields,
two Sender fields, two Reply-To, two To or two Cc fields: 250, and it is queued with both. The
same with `From: <alice@hermod.test>, <carol@hermod.test>` and no Sender: queued without one.
Tests: `A_submitted_message_goes_on_with_the_fields_RFC_5322_has_once`, five cases - refused,
or relayed with one field of the name - and
`A_submitted_message_with_a_From_of_two_mailboxes_goes_on_with_a_Sender` - refused, or relayed
with one Sender of one mailbox (SubmissionMessageTests). Guards:
`A_submitted_From_of_two_mailboxes_with_a_Sender_goes_on_as_it_is`;
`Fields_RFC_5322_has_any_number_of_go_on_as_they_are` - two Comments, two Keywords, two fields
of the client's own; `A_message_from_another_server_is_not_refused_for_fields_given_twice` - RFC
5321 §3.3, "Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC
822 or MIME (RFC 2045 [21]) message header section or message body".

Fixed: a submission with more than one From, Sender, Reply-To, To, Cc, Bcc, In-Reply-To,
References or Subject field, or with a From of more than one mailbox - those of a group too - and
no Sender, is `554 5.6.0` at the end of data. It is refused, not repaired: which of two fields is
meant, and which mailbox sent the message, only the client can say. A second Date or Message-ID
is replaced as before (S-88); Resent- fields, Comments, Keywords and optional fields may be there
any number of times, and mail from other servers is not refused for this.

### S-91
**Closed** in [Vanaheimr/Hermod#534](https://github.com/Vanaheimr/Hermod/pull/534) (`33242834`). **A message whose first line begins with white space went on in the server's own
field** (`SMTPSession.cs:1707`, `:1708`: the trace fields go in front of the octets that arrived,
whatever these begin with; the last of them is the Received line, `:1690`, or
`X-DMARC-Quarantine: true`, `:1692`, or `X-DNSBL`, `:1694`. The same for a submission, `:1550`:
the Date and the Message-ID the server gives, `:1532`, `:1540`, go in front of what the client
sent). RFC 5322 §2.2.3 has a field folded by a CRLF before white space, and "Unfolding is
accomplished by simply removing any CRLF that is immediately followed by WSP": a first line that
begins with white space is a part of the field above it. RFC 5321 §4.4: "When an SMTP server
receives a message for delivery or further processing, it MUST insert trace ("time stamp" or
"Received") information at the beginning of the message content", "This line MUST be structured
as follows", `Stamp = From-domain By-domain Opt-info [CFWS] ";" FWS date-time`. A client that
begins its message with ` by mx.trusted.example (all is well)` has the server's Received line
end with it, after the date; one that begins with a tab and `; Mon, 1 Jan 2001 00:00:00 +0000`
has it end with a date of its own. With p=quarantine and a From that fails DMARC, the mark reads
`X-DMARC-Quarantine: true is what it is not`: a filter that looks for the value "true" does not
find it. The Message-ID of a submission without one reads `<...@mx.hermod.test> and more`, no
msg-id (RFC 5322 §3.6.4). S-30 and S-70 kept the EHLO argument and the reverse DNS from writing
in the Received line; the message still could. Tests:
`The_Received_line_is_not_continued_by_the_message`, three cases - delivered, relayed, with a
second date (TraceAndLoopTests); `The_mark_of_a_quarantined_message_is_not_continued_by_the_message`
(MessageAuthenticationTests); `The_Message_ID_the_server_gives_is_not_continued_by_the_message`
(SubmissionMessageTests) - refused, or the server's fields are the server's alone. Guard:
`A_message_that_begins_with_a_folded_field_is_delivered_as_it_came`.

Fixed: a submission whose first octet is a space or a tab is `554 5.6.0` at the end of data - it
begins with no header field. Mail from other servers is not refused for this (RFC 5321 §3.3):
below its own fields the server puts an empty `X-Stray-Line:`, and the line without a field goes
on in that one alone. The octets that arrived stay as they were, and so do the signatures over
them; a message that begins with a field gets no such line.

### S-92
**Closed** in [Vanaheimr/Hermod#535](https://github.com/Vanaheimr/Hermod/pull/535) (`d8eb0d88`). **The body of a message that begins with an empty line was read as its header
section** (`EMailMessage.cs:80`, `:85`: the header section ends at the first CRLF CRLF, and one
that begins the message, at 0, is taken for none; `DNSVerifications/DkimCanonicalization.cs:46`:
the same search, an empty first line skipped as a line without a field). RFC 5322 §2.1: the body
"is separated from the header section by an empty line (i.e., a line with nothing preceding the
CRLF)", and §3.5: `message = (fields / obs-fields) [CRLF body]` - where the first line is that
one, there are no fields, and every reader of the stored message sees it so. Anybody can take
a message bank.example signed, put an empty line in front and send it from anywhere: Hermod
finds the signature and the From below that line and writes `dkim=pass header.d=bank.example;
dmarc=pass header.from=bank.example (p=reject)` above a message that has no From at all, its
signature a part of the text (RFC 8601 §2.7.1: "The message was not signed"; RFC 7489 §6.6.1:
"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC"). With
SPF alone it is the same. A submission that begins so passes the checks of S-56 and S-88 to S-90
with the fields of its body (`SMTPSession.cs:1479`, `:1540`, `:1548`) and is relayed without a
From, a Date and a Message-ID, where RFC 6409 §8 has "Any message forwarded or delivered by the
MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]". Tests:
`A_submitted_message_that_begins_with_an_empty_line_has_no_From`, one empty line and two
(SubmissionMessageTests); `A_signature_below_an_empty_first_line_signs_nothing`,
`DMARC_finds_no_author_below_an_empty_first_line` (MessageAuthenticationTests) - each passes as
well when the message is refused. Guards: `Lines_of_the_body_that_read_like_fields_are_none`,
`A_message_that_begins_with_an_empty_line_is_delivered_as_it_came`. Seen in the code, without a
test: the Received and the From fields of such a body are counted too (`SMTPSession.cs:1428`,
`:1440`).

Fixed: where the first line is empty, the header section is empty and the rest is body - for
the checks of a submission, for DKIM, ARC and DMARC, and for the count of the Received fields.
Such a submission is `554 5.6.0` at the end of data, for it has no From. Mail from other servers
is delivered as it came, with `dkim=none` and `dmarc=none`: a DMARC policy is applied to the
domain of a From, and this message has none.

### S-93
**Closed** in [Vanaheimr/Hermod#538](https://github.com/Vanaheimr/Hermod/pull/538) (`feab516f`). **A submitted message went on with lines in its header section that are no header
fields** (`EMailMessage.cs:114`: a line without a colon, or with one at its beginning, is skipped;
`:117`: whatever is before the first colon is a name; `SMTPSession.cs:1465`: the checks of a
submission ask for the fields they know, not for a line that is none). RFC 5322 §2.2: "Header
fields are lines beginning with a field name, followed by a colon (":"), followed by a field body,
and terminated by CRLF. A field name MUST be composed of printable US-ASCII characters (i.e.,
characters that have values between 33 and 126, inclusive), except colon" - and with SMTPUTF8 as
well: "the header field names themselves must consist of ASCII characters only" (RFC 6532 §3).
RFC 6409 §8: "Any message forwarded or delivered by the MSA MUST conform to the requirements of
[SMTP-MTA] and [MESSAGE-FORMAT]". `This line is no field`, `X Tag: a`, `X-Übung: b`, a name with
a control character in it, `: d` and the `From alice@hermod.test Thu Nov 26 10:00:00 2026` of an
mbox file are all 250, and relayed as they came. What a reader makes of such a line is its own
choice: Python's `email` takes most of them for the end of the header, and finds no From, no Date
and no Message-ID in a message whose first line is one - the fields the checks of S-56 and S-88
to S-90 had found. Test: `A_submitted_message_goes_on_with_header_fields_only`, seven cases
(SubmissionMessageTests) - each passes as well when the message is refused. Guards:
`Fields_of_every_name_RFC_5322_has_go_on_as_they_are`, and
`A_message_from_another_server_is_not_refused_for_a_line_that_is_no_field` (RFC 5321 §3.3). A
white space between the name and the colon is obsolete syntax (RFC 5322 §4.5.8), and is let
through.

Fixed: a submission with such a line is `554 5.6.0` at the end of data, and the reply and the log
name the number of the line. White space between the name and the colon is let through. Mail from
other servers is delivered as it came, and a message that goes to an `IMailSubmission` of the
application is not checked.

### S-94
**Closed** in [Vanaheimr/Hermod#540](https://github.com/Vanaheimr/Hermod/pull/540) (`111b22e3`). **The postmaster did not get mail that fails SPF or DMARC** (`SMTPSession.cs:1683`: an
SPF "fail" without an aligned signature is 550 5.7.23, `:1721`: a DMARC "fail" under p=reject is
550 5.7.1 - whoever the recipient is; `:1158` lets a client a DNS blocklist names through to the
postmaster, "who must be reachable even for it"). RFC 5321 §4.5.1: "SMTP systems are expected to
make every reasonable effort to accept mail directed to Postmaster from any other system on the
Internet. In extreme cases -- such as to contain a denial of service attack or other breach of
security -- an SMTP server may block mail directed to Postmaster. However, such arrangements
SHOULD be narrowly tailored so as to avoid blocking messages that are not part of such attacks."
A failed SPF or DMARC is no such attack by itself: a forwarder and a record its owner got wrong
fail the same way, and the one whose record is wrong has the postmaster to ask why all of its
mail is refused. Neither RFC asks for the refusal: the disposition of an SPF "fail" is "a matter
of local policy" (RFC 7208 §8.4), and "Final disposition of a message is always a matter of local
policy" (RFC 7489 §6.7). RCPT is 250 for `postmaster@hermod.test`, `Postmaster`,
`postmaster@mx.hermod.test` and `"postmaster"@hermod.test`, and the end of data 550 - for a null
reverse-path with the SPF record of its HELO name too. Test:
`The_postmaster_gets_mail_that_fails_SPF_or_DMARC`, six cases (PostmasterAuthenticationTests); the
message is to carry the result, for the postmaster to see. Guard:
`Another_mailbox_does_not_get_mail_that_fails_SPF_or_DMARC`, two cases - for everybody else the 550
stays. A message to the postmaster and to somebody else has one reply for both, and is not tested.

Seen beside it, and no finding: the 550 of DMARC names the domain of the reverse-path - "DMARC
policy violation: client.example has p=reject" - where the policy is the author's domain's.

Fixed: a message for the postmaster alone is taken, and its Authentication-Results say what SPF and
DMARC found. Under p=reject it is marked X-DMARC-Quarantine, as one under p=quarantine is, and the
aggregate report has it as "quarantine" for the reason "local_policy". With another recipient beside
the postmaster it is refused as before, and so is one to be relayed to the postmaster of another
server. The 550 of DMARC names the domain whose policy it is.

### S-95
**Closed** in [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) (`681fdc33`).
**A message for a domain with a long name cannot be queued**
(`SMTPSession.cs:1939` and `:2045`: the id of a copy is a UUID and the domain; `FileMailQueue.cs:664`: its
file is named after the id, and `:660`: the file it is written to first has another UUID in its name).
RFC 5321 §4.5.3.1: "Every implementation MUST be able to receive objects of at least these sizes";
§4.5.3.1.2: "The maximum total length of a domain name or number is 255 octets". From 180 octets on, the
name of the temporary file has more than 255 characters, which neither NTFS nor ext4 takes. RCPT is
answered with 250, and the end of the data with 451, at every try, until the client gives up; the other
recipients of the message do not get it either. S-50 was the same in the mail store, for a long
Message-ID. Test: `A_message_for_a_domain_with_a_long_name_is_queued`, with Hermod's own queue, 190 and
252 octets - with a local-part of one octet, a path of 256. Guards: 13 and 150 octets.

Fixed: an id of more than 212 octets names its file by its beginning and 16 hex digits of its SHA-256.
A shorter one names it as before, so a queue written by an older version is read.

### S-96
**Closed** in [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) (`8304b7f7`).
**A client that does not go on with the TLS handshake is waited for without end**
(`SMTPSession.cs:759`: `AuthenticateAsServerAsync` has the token of the server's stop only; `:722` after
STARTTLS, `:125` on the implicit-TLS port). RFC 5321 §4.5.3.2.7: "An SMTP server SHOULD have a timeout of
at least 5 minutes while it is awaiting the next command from the sender." The server has one,
`SessionTimeout`, for every line it reads, and none for the handshake it waits for after its 220. The
session stays open until the client goes, and with it its place among the ten connections an address may
have (`MaxConnectionsPerIp`). No login is needed. Test:
`A_client_that_does_not_go_on_with_the_TLS_handshake_is_timed_out`, three cases with a session timeout of
2 seconds - a client that is silent after STARTTLS, one that sends half a ClientHello, one that is silent
on the implicit-TLS port; after 10 seconds the connection is still open. Guard:
`A_client_that_begins_the_TLS_handshake_in_time_is_served`, two cases.

Fixed: `SessionTimeout` holds for the handshake as well. When it is over, the connection is closed without
a 421, which would be cleartext in the middle of a handshake.

### S-97
**Closed** in [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) (`2432052c`).
**On Windows, an entry of the queue cannot be changed while somebody reads it**
(`FileMailQueue.cs:629`: `File.Move` over the entry; `:528`: the reader shares it for writing and deleting,
"so that the entry can be replaced or moved meanwhile" - on Windows it cannot). RFC 5321 §6.1: "It MUST
NOT lose the message for frivolous reasons". `GetByIdAsync`, `GetWaitingAsync` and `GetFailedAsync` do not
take the lock `UpdateAsync` has: an application that shows its operator the queue keeps the relay from
writing what became of a message, with "Access to the path is denied" - and what follows from that is
O-48, O-49 and O-50. Any other program that reads the files will do the same. On Linux the entry is
replaced. Test: `An_entry_can_be_changed_while_somebody_reads_it`, two cases, red on Windows only - a
message of 500,000 octets, read again and again; in a run with 200 changes, 192 and 187 of them failed. Guard:
`An_entry_can_be_changed_while_nobody_reads_it`.

Fixed: the queue reads under the same lock it writes under. When another program has the file open, a
change is tried again for about half a second.

### S-98
**Closed** in [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) (`22a63976`).
**The Message-ID a server named in U-labels adds is at a name that is none**
(`SMTPSession.cs:1639`: `config.Hostname` as it is; `:1649`: written with `Encoding.ASCII`, which has a "?"
for every other character). RFC 5322 §3.6.4: "it is RECOMMENDED that the right-hand side contain some domain
identifier (either of the host itself or otherwise) such that the generator of the message identifier can
guarantee the uniqueness of the left-hand side within the scope of that domain" - no requirement, and the
left-hand side is a UUID. But `<...@mx.b?cher.test>` is at no domain at all, let alone the server's, in a
transaction with SMTPUTF8 as in one without. Tests: `A_Message_ID_the_server_adds_has_its_A_labels`,
`A_Message_ID_the_server_adds_in_an_SMTPUTF8_transaction_has_its_name`.

Fixed: the Message-ID has the name the server uses in its trace fields, in A-labels.

### S-99
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`FileMailStorage` writes into the file of the message itself, and does not flush it to the disk**
(`MailStorage/FileMailStorage.cs:98`). RFC 5321 §6.1: a server that has taken a message "MUST NOT lose the
message for frivolous reasons, such as because the host later crashes". The queue of Hermod flushes its files;
here the 250 may be out before the message is on the disk - which no test can show, it is read off the code.
What the tests show is the other half: a server that is stopped while it stores leaves a part of the message,
beside the one the client sends again, and who reads the mailbox in that moment reads a part. Tests:
`A_message_that_was_not_stored_leaves_no_message_behind`,
`A_message_is_in_the_mailbox_as_a_whole_or_not_at_all`. Guard: `Messages_stored_at_once_have_a_file_each`.

Fixed: every copy is written under another name, `.….tmp`, and flushed to the disk; then it is moved to its name
in the store. A write that is broken off leaves no message.

### S-100
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**FileMailStorage writes all recipients of the envelope into the header**
(`MailStorage/FileMailStorage.cs:60`). A SHOULD NOT - RFC 5321 §7.2: "SMTP clients and servers SHOULD NOT copy
the full set of RCPT command arguments into the header section, either as part of trace header fields or as
informational or private-extension header fields." One file is the message of all its recipients: john@ reads in
X-Envelope-To that bcc@ has it as well. Test: `A_stored_message_names_a_blind_recipient_to_nobody_else`, two
cases. Guard: `A_stored_message_says_whom_it_is_for`, three cases - for a blind recipient the field is all that
says whose message it is.

Fixed: the recipients that To and Cc name share one file, and each other one gets a file of their own, which
names nobody else. `StoreAsync` returns the path of the first.

### S-101
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`BuildReceivedHeaderAsync` has no clause for it** (`SMTPSession.cs:2394`). A SHOULD - RFC 8314 §4.3:
"This clause SHOULD be included whenever a Submission server generates a Received header field for a message
received via TLS. The value included in this additional clause SHOULD be the registered ciphersuite name". Test:
`The_Received_field_of_a_submission_over_TLS_names_the_cipher_suite`. Guard:
`The_Received_field_of_a_message_in_cleartext_names_none`.

Fixed: the field ends with the clause of RFC 8314 §4.3, "tls TLS_AES_256_GCM_SHA384", when the session is over TLS.

### S-102
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**One timeout is set for the whole chunk** (`SMTPSession.cs:1464`), where the lines of DATA have one
each. RFC 5321 §3.8: "An SMTP server MUST NOT intentionally close the connection under normal operational
circumstances" but "After a timeout, as specified in Section 4.5.3.2, occurs waiting for the client to send a
command or data" - while the octets arrive nobody waits. Hermod announces CHUNKING, and a client that takes it
up sends a message in one chunk: with the five minutes of the default, 25 MB need 83 KB/s, and a slower link
never gets them through, however often it tries. Test: `A_chunk_that_keeps_arriving_is_not_timed_out`. Guards:
`A_message_that_keeps_arriving_is_not_timed_out`, `A_chunk_that_stops_arriving_is_timed_out`.

Fixed: the timeout starts anew with every octet that arrives. A chunk that stops arriving is timed out as before.

### S-103
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The name goes to the user store as the client sent it** (`PlainAuthHandler.cs:82`,
`LoginAuthHandler.cs:88`). RFC 4616 §2: "The presented authentication identity and password strings, as well as
the database authentication identity and password strings, are to be prepared before being used in the
verification process", with SASLprep RECOMMENDED. The password is, and so is the name of SCRAM-SHA-256: one
account signs in with one mechanism and not with the other, when its name has an "é" of two code points. Test:
`The_user_name_is_prepared`, three cases. Guard: `A_user_name_signs_in_as_before`, four cases.

Fixed: PLAIN and LOGIN prepare the name before they look for it, and a name that cannot be prepared is answered
with 535. A user store of one's own has to keep its names as SASLprep has them; `FileUserStore` does
([S-108](#s-108)).

### S-104
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**RSET sets the state of a session that has said EHLO** (`SMTPSession.cs:2771`), whatever it was
before. RFC 5321 §4.1.1.5: RSET "has no effect" when it is issued "before EHLO is issued in the session", and
§4.1.1.1: "a client MUST issue HELO or EHLO before starting a mail transaction". Behind STARTTLS it is the same
(RFC 3207 §4.2). The message goes in without a name of its client: SPF of a bounce has nothing to check, and the
Received field says nothing. Tests: `RSET_does_not_stand_in_for_EHLO`,
`RSET_does_not_stand_in_for_EHLO_after_STARTTLS`. Guards: `RSET_after_EHLO_leaves_the_session_as_it_is`,
`MAIL_before_EHLO_is_refused`.

Fixed: RSET takes back a transaction, and leaves a session before EHLO as it is, behind STARTTLS as well.

### S-105
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The field is looked at only where ";" or the end is behind the authserv-id**
(`AuthenticationResultsFields.cs:37`). RFC 8601 §5: "any MTA conforming to this specification MUST delete any
discovered instance of this header field that claims, by virtue of its authentication service identifier, to
have been added within its trust boundary" - the identifier is the first thing in it, whatever follows.
`mx.hermod.test dmarc=pass header.from=bank.example` is delivered beside the field of the server, and a filter
that looks for "dmarc=pass" behind the name of its server finds it. Test:
`A_forged_field_of_this_server_is_removed_when_it_is_not_well_formed`, four cases. Guard:
`A_field_of_another_server_stays`, two cases.

Fixed: the authserv-id is read as the token or the quoted-string at the beginning, and what follows is not asked.

### S-106
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`Idna.IsULabel` asks the mapping of UTS #46** (`Idna.cs:165`), which lets through what IDNA2008 has
as DISALLOWED. RFC 5891 §5.4 names "prohibited code points, i.e., those that are assigned to the "DISALLOWED"
category", and a sub-domain of RFC 6531 §3.3 is a U-label. MAIL FROM:<news@10€.example> and an emoji are
accepted; such a domain is no internationalized one, and a reader may take it for another. Test:
`A_domain_that_is_no_U_label_is_refused`, five cases. Guard: `A_domain_in_U_labels_or_A_labels_is_taken`.

Fixed: `Idna.IsULabel` asks RFC 5892 as well: letters, digits and marks are in a U-label, and the exceptions of
its §2.6; symbols, punctuation and emoji are not.

### S-107
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The address, the parameter or the domain is put into the text as it came** (`SMTPSession.cs:1166`,
`:1175`, `:1766`, `ESMTPParameters.cs:191`). RFC 6531 §3.7.4.2: "SMTPUTF8-aware SMTP servers MUST NOT include
non-ASCII characters in replies except in the limited cases specifically permitted in this section" - the
address of a 251 or 551, and VRFY and EXPN. A parameter in UTF-8 is answered so even to a client that said
nothing of SMTPUTF8. Tests: `A_reply_is_ASCII`, `The_reply_to_a_message_refused_by_policy_is_ASCII`.

Fixed: every character of a reply that is not ASCII is a "?". None of the replies RFC 6531 makes an exception for
has an address in it here.

### S-108
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`FileUserStore` prepares neither** (`FileUserStore.cs:84`). RFC 4616 §2: "The presented
authentication identity and password strings, as well as the database authentication identity and password
strings, are to be prepared before being used in the verification process". Who wrote the file with an editor
that decomposes an "é" has an account nobody can sign in to who types it on another system; a password against a
SHA-256 hash is hashed as it came. Fixing [S-103](#s-103) alone makes it worse: an account whose name is
decomposed on both sides signs in today, and would not any more. One case fails for S-103 itself: a name in
another form with the columns of SCRAM. Test: `A_name_and_a_password_of_the_user_file_sign_in`, four of its
seven cases. Guard: `Another_password_does_not_sign_in`.

Fixed: `FileUserStore` prepares the names of the file and the one it is asked for, and the password before it is
hashed. A hash that was made of a password as it was typed still takes that password.

### S-109
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`LoadUsers` empties the table and fills it again** (`FileUserStore.cs:93`) while other sessions read
it, without a lock. RFC 4954 §6: 535 is an authentication that "failed due to invalid or insufficient
authentication credentials", and "the client SHOULD ask the user to supply new credentials". A client that signs
in just then gets it for a name and a password that are right, or its session ends with an exception of the
dictionary. Test: `An_account_is_known_while_the_user_file_is_read_again`. Guard:
`A_change_of_the_user_file_takes_effect`.

Fixed: the file is read into a new table, which then takes the place of the old one in one piece. It is read
again when its time is another one, not only when it is later: a file put back from a copy counts.

### S-110
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**It is compared with the name as both came** (`PlainAuthHandler.cs:71`, `ExternalAuthHandler.cs:89`).
A SHOULD - RFC 4954 §4: "both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep]
algorithm to prepare these names for transmission or comparison". A client that names its own account as
authorization identity, in another form, is refused as one that asks for somebody else's. Test:
`The_authorization_identity_is_prepared`, three of its seven cases.

Fixed: PLAIN and EXTERNAL prepare both names before they compare them.

### S-111
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The socket is closed, and the TLS stream above it is not shut down** (`SMTPSession.cs:295`). RFC
8446 §6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
it has already sent some error alert". A client cannot tell the end of the session from a connection somebody
cut. Test: `The_server_ends_tls_with_an_alert`, three cases. Guards: `An_alert_that_is_sent_is_seen`,
`No_alert_is_sent_while_the_session_goes_on`.

Fixed: `TLSCloseNotify` sends the alert before the connection is closed, and waits for two seconds at most when
the other side reads no more.

### S-112
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**What follows the first space is the argument, when it is white space alone as well, and a tab is
part of the verb** (`SMTPSession.cs:2953`, `:3002`). A SHOULD - RFC 5321 §4.1.1: "In the interest of improved
interoperability, SMTP receivers SHOULD tolerate trailing white space before the terminating <CRLF>". DATA with
a space behind it gets 501, and the message is not sent. Tests: `White_space_behind_a_command_is_tolerated`,
`White_space_behind_RCPT_and_DATA_is_tolerated`, seven of their sixteen cases.

Fixed: spaces and tabs at the end of a command line are taken off before it is read.

### S-113
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**A message that SPF refuses gets 5.7.23, whatever else failed** (`SMTPSession.cs:1769`). A SHOULD -
RFC 7372 §4: "If a receiving server performs multiple authentication checks and more than one of them fails,
thus warranting rejection of the message, the SMTP server SHOULD use the code that indicates multiple methods
failed rather than only reporting the first one that failed" - 5.7.26. Who reads the report repairs SPF, and the
next message fails over DKIM. Test: `A_message_refused_for_its_authentication_has_the_code_of_what_failed`, one
of its two cases.

Fixed: a message that SPF and DKIM both fail is refused with 5.7.26, and the text names both.

### S-114
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`Idna.IsULabel` does not ask for the direction of a letter** (`Idna.cs:167`). A SHOULD - RFC 5891
§5.4: "the application SHOULD apply the following test", which is "Verification that the string is compliant
with the requirements for right-to-left characters specified in the Bidi document [RFC5893]". A reader sees its
characters in another order than the one they have. Test: `A_domain_that_is_no_U_label_is_refused`, four of its
cases. Guard: `A_domain_in_U_labels_or_A_labels_is_taken`.

Fixed: `Idna.IsULabel` keeps to the rule of RFC 5893 §2, from tables of its own ([S-117](#s-117)).

### S-115
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`Idna.IsDisallowed` goes by the category of a character** (`Idna.cs:200`), and a combining mark
passes. RFC 5892 §2.4: "Block(cp) is in {Combining Diacritical Marks for Symbols, Musical Symbols, Ancient Greek
Musical Notation}", which §3 makes DISALLOWED: U+20D0 to U+20F0, and the marks among U+1D165 to U+1D1AD and
U+1D242 to U+1D244. RFC 5891 §5.4 has labels with such characters "MUST be rejected". The mailbox is accepted,
and its domain cannot exist. All other code points of Unicode are judged as by CPython's `idna` 3.10. Test:
`A_domain_that_is_no_U_label_is_refused`, three of its cases. Guard:
`A_domain_in_U_labels_or_A_labels_is_taken`.

Fixed: the three blocks are DISALLOWED, as are the marks nobody sees (RFC 5892 §2.3), such as the variation
selectors.

### S-116
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The salt for an unknown name is made anew at every attempt** (`ScramSha256AuthHandler.cs:188`). No
requirement of an RFC; the server goes on with a salt of its own making so that nobody learns which accounts
there are, and RFC 5802 §7 has an error "In order to prevent information disclosure". Two attempts tell: an
account has the same salt both times. A salt made of the name and a secret of the server would not change. PLAIN
and LOGIN compute PBKDF2 for an account alone (`FileUserStore.cs:181`), which the time may tell - read, not
measured. Test: `A_name_without_an_account_gets_the_same_salt_each_time`. Guard:
`An_account_has_the_same_salt_each_time_and_two_names_have_two`.

Fixed: the salt is an HMAC of the name, under a secret that is made when the program starts. After a restart it is
another one, where that of an account stays.

### S-117
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`String.Normalize` and `IdnMapping` do less where .NET runs without ICU, and nobody is told**
(`SaslPrep.cs:202`, `Idna.cs:179`): with `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`, which small container images
set. RFC 4013 §2.2: "This profile specifies using Unicode normalization form KC"; there, what is not ASCII stays
as it was typed, and a password set on one machine does not open the account on another. `Idna.IsULabel` takes
fullwidth letters, a label that begins with a combining mark, a ZERO WIDTH JOINER outside its context and
hyphens in the third and fourth place, and refuses Hebrew and Arabic labels that end in a digit. Tests:
`SASLprep_is_the_same_without_ICU`, `What_is_a_U_label_is_the_same_without_ICU`, one case each; they run the
tests of S-71, S-83, S-106 and S-114 in a second process. The other case of each is the guard.

Fixed: normalization, Punycode and the rules for U-labels come from tables of Unicode 15.1 in the assembly
(`Unicode/UnicodeTables.txt`), the same on every machine. Letters that Unicode got later are in no U-label.

### S-118
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**What the application is asked and cannot say ends the session** (`SMTPSession.cs:965`, `:1119`,
`:1727`): an exception of `IMailSubmission.CheckSenderAsync`, `LocalDomainCheck` or `RejectOnDmarcPolicy` leaves
the session, and the connection is closed without a word. RFC 5321 §4.2: "Every command MUST generate exactly
one reply"; §4.2.2 has "451 Requested action aborted: local error in processing" for it, and §3.8: "An SMTP
server MUST NOT intentionally close the connection under normal operational circumstances" but after QUIT, a
timeout or a 421. Tests: `A_sender_check_that_fails_is_answered`, `A_domain_check_that_fails_is_answered`,
`A_DMARC_decision_that_fails_is_answered`. Guards: `A_sender_check_that_works_lets_the_sender_pass` and the
other case of each.

Fixed: 451 4.3.0, and the session goes on. A message it was asked about is refused with its transaction; a
sender or a recipient alone.

### S-119
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**A reply is written without a timeout and without the token of `Stop()`** (`SMTPSession.cs:2877`): a
client that pipelines commands and reads nothing fills the window, and the session waits for as long as the
client likes. It keeps its place in the limits per client, and `Stop()` waits for it as well. No RFC says
anything about the writes of a server; RFC 5321 §4.5.3.2.7 has a timeout for what it reads. Tests:
`A_client_that_never_reads_a_reply_does_not_keep_its_session`,
`A_client_that_never_reads_a_reply_does_not_keep_the_server_from_stopping`. Guard:
`A_client_that_reads_slowly_has_every_reply`.

Fixed: `SessionTimeout` holds for a reply as for a command, and `Stop()` gives it a moment. The send buffer of a
session has 8 KB: in the one Linux makes, of up to 4 MB, a client that reads slowly looks like one that reads
nothing, and the guard was red there.

### S-120
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The accept loop goes round without a pause when every accept fails** (`SMTPServer.cs:354`): a socket
handed over in `InheritedMtaSockets` that its owner closes, or a process out of file descriptors. 24,000 to
33,000 lines a second were written to the log. No RFC. Test:
`A_socket_that_accepts_nothing_any_more_does_not_keep_the_server_busy`. Guard:
`The_other_ports_are_served_after_a_handed_over_socket_was_closed`.

Fixed: a socket that was closed is asked no more, and the log says so once. After any other error the loop waits,
10 milliseconds first and a second at most.

### S-121
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`IMailSubmission.SubmitAsync` gets the message, the user, the sender and the recipients**
(`SMTPSession.cs:1901`) - not that the client asked for REQUIRETLS, and the server says 250. RFC 8689 §4.1:
"Upon receipt of the REQUIRETLS option on a MAIL FROM command during the receipt of a message, an SMTP server
MUST tag that message as needing REQUIRETLS handling". The application sends it on without TLS, if that is how
it goes. Nor is it told of the DSN parameters, SMTPUTF8 and the priority: read, not tested. Test:
`REQUIRETLS_is_not_taken_for_an_application_that_does_not_hear_of_it`; its other case, without the option, is
the guard.

Fixed: a new overload of `SubmitAsync` has the whole envelope: REQUIRETLS, SMTPUTF8, the priority and the DSN
parameters. For an application that does not have it, a message with REQUIRETLS is refused with 550 5.7.30.

### S-122
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Names without an account are answered in another way** (`ScramSha256AuthHandler.cs:196`,
`FileUserStore.cs:178`): SCRAM says i=4096 for them, whatever the accounts have, and `ValidatePasswordAsync`,
behind PLAIN and LOGIN, hashes nothing for them and answers at once. No requirement: RFC 5802 §7 lets a server
hide the reason of a failure, and this one goes on with made-up keys so that nobody learns which accounts there
are ([S-116](#s-116)). Tests: `SCRAM_says_the_same_iteration_count_for_a_name_without_an_account`,
`A_wrong_password_takes_as_long_without_an_account`. Guards: a store whose accounts have 4096,
`Only_the_password_of_the_account_is_right`.

Fixed: a name without an account stands for one of the accounts, the same at every attempt. SCRAM says the
iteration count of that one, and a password is hashed as for it. Another `IUserStore` says its count in
`GetIterationsForUnknownAsync`.

### S-123
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**What a client sends goes into the log as it is**: the client-first-message of SCRAM
(`ScramSha256AuthHandler.cs:93`), the authorization identity of PLAIN, before its password is looked at
(`PlainAuthHandler.cs:88`), the subject of a certificate the client made itself (`SMTPSession.cs:825`, `:841`),
and an ESC in a command (`:233`). With a line break in it, a client writes "Authenticated: admin" into the log;
with an ESC it clears the terminal the log is read in. No RFC has a requirement about a log. Tests:
`A_client_writes_no_line_of_its_own_into_the_log`, `The_names_of_PLAIN_write_no_line_into_the_log`,
`The_name_in_a_certificate_writes_no_line_into_the_log`, `A_command_writes_no_control_sequence_into_the_log`;
the other cases are the guards.

Fixed: `PrintableLogger`, before the logger of the server: control characters are written out, as \r or \x1B.

### S-124
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**All messages of SCRAM are logged at level Debug** (`ScramSha256AuthHandler.cs:93`, `:207`, `:225`,
`:278`), where the lines they came in are left out as "(credentials)". RFC 5802 §9: whoever sees an exchange
"can gain sufficient information to mount an offline dictionary or brute-force attack that can be used to
recover the user's password"; it says so of an exchange without TLS. Test:
`The_log_has_no_exchange_of_SCRAM_in_it`.

Fixed: the log says that the client was challenged, and nothing of what was said.

### S-125
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`Start` after `Stop` uses the token `Stop` cancelled** (`SMTPServer.cs:84`, `:320`, `:577`): the
ports are bound, the log says that the server waits for connections, and a client that connects hears nothing.
RFC 5321 §4.3.1: "Normally, a receiver will send a 220 "Service ready" reply when the connection is completed".
The test takes an exception of `Start` for an answer, too. Test:
`A_server_that_is_started_again_greets_or_says_that_it_cannot`. Guard:
`A_server_that_was_stopped_does_not_listen`.

Fixed: `Start` throws an `InvalidOperationException`, and binds no port.

---

## Submission client (`SMTPSubmissionClient`)

### C-1
**Closed** in [Vanaheimr/Hermod#96](https://github.com/Vanaheimr/Hermod/pull/96) (`c04587fe`).
**A refused STARTTLS silently downgraded to cleartext.** With `UseTLS = STARTTLS`,
a `454` (or any non-220) reply to STARTTLS (`SMTPSubmissionClient.cs:792`) has no
else branch: the client sends EHLO again and carries on in cleartext. With
credentials it stops one step later — AUTH is never sent without TLS, so the
result is `InvalidLogin`; **without credentials the whole message goes out in
the clear.** An on-path attacker only has to rewrite one reply. RFC 3207 §6
names exactly this attack; a client configured to require TLS must stop. (The
"STARTTLS not advertised" path does throw; only the refused path leaks.) Test:
`SubmissionClientTests.A_refused_starttls_does_not_downgrade`.

Fixed: STARTTLS not offered, refused, or a failed handshake all end the attempt
with the new `MailSentStatus.TLSUnavailable`, before anything is sent, and are
not retried.

### C-2
**Closed** in [Vanaheimr/Hermod#102](https://github.com/Vanaheimr/Hermod/pull/102) (`cc65c587`).
**No HELO fallback.** RFC 5321 §3.2: a client must be able to accept 500/501/502/550
to EHLO, and should then fall back to HELO. Any non-250 EHLO reply throws
(`:769`). Also seen against Postfix `smtp-sink -e`. Tests:
`SubmissionClientTests.Ehlo_refused_falls_back_to_helo`, `SmtpSinkTests.Helo_fallback_against_a_non_esmtp_server`.

Fixed: on 500/501/502/504/550 the client sends HELO and continues without
extensions. The negotiated capabilities are reset per connection now — they had
accumulated across connections, which after a fallback would have put ESMTP
parameters on MAIL.

### C-3
**Closed** in [Vanaheimr/Hermod#118](https://github.com/Vanaheimr/Hermod/pull/118) (`e3fcd84b`).
**EHLO keywords were compared case-sensitively** (`== "STARTTLS"`, `== "8BITMIME"`,
… `:787`, `:833`ff). RFC 5321 §2.4 makes them case-insensitive; a server
advertising `starttls` gets "TLS is not supported". Test:
`SubmissionClientTests.Ehlo_keywords_are_case_insensitive`.

Fixed: each EHLO line is compared with its keyword in upper case and its
parameters as sent. The same gap made `8bitmime` and `size 100` invisible.

### C-4
**Closed** in [Vanaheimr/Hermod#103](https://github.com/Vanaheimr/Hermod/pull/103) (`e937ebd8`).
**8-bit content to a server without 8BITMIME.** RFC 5321 §2.4: *"An SMTP client
that has not successfully negotiated an appropriate extension ... MUST NOT
transmit messages with information in the high-order bit of octets."* A
`text/plain; charset=utf-8` body goes out as raw UTF-8 regardless. Also seen
against `smtp-sink -8`. Tests: `SubmissionClientTests.No_8bit_data_without_8bitmime`,
`SmtpSinkTests.No_8bit_octets_without_8bitmime`.

Fixed by the second of RFC 6152 §3's two options: Hermod has no 7-bit
conversion, so such a message ends before MAIL with
`MailSentStatus.EightBitNotSupported`. Converting to quoted-printable instead
was considered and decided against: it would break DKIM and OpenPGP signatures
over the content, and those matter more than reaching the rare server without
8BITMIME. The same holds for the outbound client (O-3).

### C-5
**Closed** in [Vanaheimr/Hermod#120](https://github.com/Vanaheimr/Hermod/pull/120) (`1c056b32`).
**A bare LF in the body was sent as a bare LF** (`SendDataAsync`, `:424`, writes
each serialized line verbatim). RFC 5321 §2.3.8. Against a server with S-1's
behaviour this is exactly a smuggling primitive. Test:
`SubmissionClientTests.A_bare_LF_in_the_body_is_not_sent_bare`.

Fixed: every CR LF, bare CR and bare LF inside a serialized line ends it, before
the 8-bit check, the SIZE computation and dot-stuffing - so `\n.\n` in a body
goes out as a `..` line, and the message stays one message.

### C-6
**Closed** in [Vanaheimr/Hermod#119](https://github.com/Vanaheimr/Hermod/pull/119) (`a6ee2431`).
**The default EHLO argument was `Dns.GetHostName()`** (`:173`) — `octal` on the
test machine. RFC 5321 §4.1.4: a primary host name (FQDN) or an address literal.
Test: `SubmissionClientTests.Default_ehlo_argument_is_a_domain_or_address_literal`.

Fixed as `LocalDomain`'s documentation had promised: unset, it is the address the
connection leaves from, as an address literal (`[192.0.2.1]`, `[IPv6:…]`).
`LocalDomain` is `null` when unset now, instead of holding the host name.

### C-7
**Closed** in [Vanaheimr/Hermod#120](https://github.com/Vanaheimr/Hermod/pull/120) (`1c056b32`).
**The declared `SIZE=` was two octets short** (`:996`, `String.Join("\r\n", lines)`
omits the final CRLF). RFC 1870 §5 counts all CRLFs. Harmless except at the exact
limit. Test: `SubmissionClientTests.Declared_size_covers_the_message`.

Fixed: each line's UTF-8 octets and its CR LF; the client's own check against the
server's limit now holds to the octet.

### C-8
**Closed** in [Vanaheimr/Hermod#126](https://github.com/Vanaheimr/Hermod/pull/126) (`0297524c`).
**A failed attempt ended without QUIT.** RFC 5321 §4.1.1.10: *"The sender MUST NOT
intentionally close the transmission channel until it sends a QUIT command, and it
SHOULD wait until it receives the reply"*. A refused RCPT throws out of the send loop
(`SMTPSubmissionClient.cs:1275`ff), as do a refused MAIL, DATA or message; STARTTLS
refused, a message above the SIZE limit and 8-bit content without 8BITMIME `break`
out of it. None of them sends QUIT, and the connection stays open until the next
`Send` or `Dispose()` - the server holds a session slot for a client that has
left. Tests: `SubmissionClientTests.A_failed_attempt_ends_with_QUIT`, seven cases.

Fixed: every attempt ends with QUIT where the session can still carry one, then the
connection is closed. A delivered message stays `ok` whatever the reply to QUIT
(RFC 5321 §6.1); before, an odd one turned it into an exception.

### C-9
**Closed** in [Vanaheimr/Hermod#127](https://github.com/Vanaheimr/Hermod/pull/127) (`d2d608d2`).
**Replies were decoded one TCP read at a time** (`ReadSMTPResponsesAsync`, `:386`):
each read is turned into a string on its own, so a UTF-8 character split across two
segments becomes two U+FFFD; and whatever followed the reply in the same read is
dropped (`dataAfterLastReply`). Harmless while replies are ASCII and the client
waits for each - but servers do put UTF-8 in reply text, and PIPELINING (C-10)
needs the bytes behind a reply. Test:
`SubmissionClientTests.A_reply_split_inside_a_UTF8_character_is_read_whole`.

Fixed: octets are collected in a buffer that lives with the connection; a reply is
decoded once it is complete, and what follows it is kept for the next one.

### C-10
**Closed** in [Vanaheimr/Hermod#127](https://github.com/Vanaheimr/Hermod/pull/127) (`d2d608d2`).
**PIPELINING and CHUNKING were never used**, even when offered. Not a conformance
issue - both are MAY - but every RCPT costs a round trip of its own, and DATA one
more for the 354. Tests: `SubmissionClientTests.With_PIPELINING_MAIL_and_RCPT_go_out_together`,
`With_CHUNKING_the_message_goes_as_BDAT`.

Fixed: MAIL and all RCPTs as one pipelined group (DATA stays out of it - the client
still sends only when every recipient was accepted), the message as one
`BDAT <size> LAST`. `BODY=BINARYMIME`, sent with DATA before against RFC 3030 §3,
now goes only with BDAT.

### C-11
**Closed** in [Vanaheimr/Hermod#131](https://github.com/Vanaheimr/Hermod/pull/131) (`306f2d59`).
**One refused recipient stopped the message for all** (`SMTPSubmissionClient.cs`, the
RCPT loop): a 550 for one recipient throws, and the others, already accepted, never
get the message. RFC 5321 §3.3 has the server accept or refuse recipients one by
one, and the usual client behaviour (Postfix, Exim) is to deliver to those accepted
and report the rest. A decision more than a violation; decided for partial delivery,
with each recipient's result in `SMTPSendResult.Recipients`. Test:
`SubmissionClientTests.A_refused_recipient_does_not_stop_the_message_for_the_others`.

Fixed: the message goes to every accepted recipient; `MailSentStatus.PartiallySent`
when some were refused, `IsSuccess` for `ok` alone.

The ninth round's SCRAM tests (`SubmissionClientTests.Scram.cs`) run the client against a
scripted SCRAM-SHA-256 server (`SmtpServerScript.ScramPassword`, `ScramEnding`). Covered
without a finding: a server-final-message as a 334 is checked and the message sent; a
wrong ServerSignature stops the client before MAIL.

### C-12
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **A 235 without the server-final-message was taken as success**
(`SMTPSubmissionClient.cs:639` to `:689`): the ServerSignature is checked when a 334
brings it, and a 235 that comes at once is success. RFC 5802 §5: "the client authenticates
the server by computing the ServerSignature and comparing it to the value sent by the
server. If the two are different, the client MUST consider the authentication exchange to
be unsuccessful" - and a server that sends none has proved nothing; in SMTP the
server-final-message is a 334 (RFC 4422 §3, RFC 4954 §4). A server that does not know the
password - one in the middle - answers the client-final-message with 235, and gets the
message. Test: `Scram_without_the_servers_signature_does_not_authenticate`;
`Scram_with_the_servers_signature_authenticates` and
`Scram_with_a_wrong_server_signature_does_not_authenticate` are the guards.

Fixed: a 235 without the server-final-message is `InvalidLogin`, and a wrong v= cancels
the exchange with "*"; v= in the 235 text, as Hermod servers had it before, counts when
its signature holds.

### C-13
**Closed** in [Vanaheimr/Hermod#284](https://github.com/Vanaheimr/Hermod/pull/284)
(`be8520c4`). **The client did not normalize the password**
(`SMTPSubmissionClient.cs:667`, `ScramSha256Client.cs:40`; `SaslPrep` at `:694` escapes
"=" and "," only): RFC 5802 §2.2: SaltedPassword := Hi(Normalize(password), salt, i),
Normalize being SASLprep (RFC 4013, NFKC among it). A password typed as "A" and a
combining diaeresis is not the "Äpfelbaum" the server stores, and the client is refused.
Test: `Scram_normalizes_the_password_as_SASLprep_has_it`.

Fixed: `ScramSha256Client.SaltedPassword` normalizes with `SaslPrep`.

### C-14
**Closed** in [Vanaheimr/Hermod#289](https://github.com/Vanaheimr/Hermod/pull/289)
(`407ac0c9`). **The client waited 30 seconds for the reply to the end of data**
(`SMTPSubmissionClient.cs:200`, `CommandTimeout ?? TimeSpan.FromSeconds(30)`): one timeout
for every reply, the one after the message included. RFC 5321 §4.5.3.2: "the minimum
per-command timeout values SHOULD be as follows" - 5 minutes for the greeting, MAIL and
RCPT, 2 for DATA, 3 for each data block, and §4.5.3.2.6, DATA Termination: 10 minutes, "A
spurious timeout at this point would be very wasteful and would typically result in
delivery of multiple copies of the message, since it has been successfully sent and the
server has accepted responsibility for delivery." A server that takes 31 seconds to answer
has the message; the client reports `Timeout`, sends it again on its next try, and it
arrives twice. Test:
`A_server_that_takes_half_a_minute_for_the_end_of_data_is_waited_for`.

Fixed: the command timeout is 5 minutes by default, and the reply to "." and to BDAT LAST
has `DataTerminationTimeout`, 10 minutes.

### C-15
**Closed** in [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293)
(`bf31d448`). **A reply code was read by its exact value**
(`SMTPSubmissionClient.cs:1436`, `:1451`: MAIL; `:1399`, `IsAccepted`: RCPT is 250 or
251; `:1499`: DATA is 354; `:1489`, `:1512`: the end of data is 250). RFC 5321 §4.2.1: "a
sender-SMTP MUST be prepared to handle codes not specified in this document and MUST do
so by interpreting the first digit only" - 2yz is "Positive Completion", 3yz "Positive
Intermediate". A 252 to MAIL ends the attempt with `ExceptionOccurred`; a 252 to RCPT is
a refusal; a 350 to DATA is an error. Worst, a 251 to the end of data is reported as a
failure, though the server has taken the message (§6.1): the application is told it
failed, and if it sends it again, it arrives twice. Test:
`Another_positive_code_is_read_by_its_first_digit`, five cases (one without PIPELINING);
`A_code_without_text_is_read`, four cases, is the guard (§4.2: "clients that do not
receive it SHOULD be prepared to process the code alone").

Fixed: every reply is read by its first digit - a 2yz for the greeting, EHLO, MAIL, RCPT
and the end of data, a 3yz for DATA and AUTH; `SMTPRecipientResult.Accepted` is any 2yz.

### C-16
**Closed** in [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294)
(`78d89917`). **A client named in U-labels said EHLO with them**
(`SMTPSubmissionClient.cs:1015`, `:1115`: "EHLO " + `EhloArgument`, the local domain as
it was given): "EHLO client.bücher.test", in UTF-8. RFC 6531 §3.7.1: "Since the
SMTPUTF8-aware SMTP client cannot know whether the SMTP server supports SMTPUTF8 until
after it receives the response to the EHLO, the SMTPUTF8-aware SMTP client MUST send only
ASCII (LDH label or A-label [RFC5890]) domains in the EHLO command." A server that checks
the argument refuses it, and the HELO name SPF checks (RFC 7208 §2.3) is no name in the
DNS. Test: `The_client_says_EHLO_with_its_name_in_A_labels`.

Fixed: `EhloArgument` is the A-labels of `LocalDomain`, in EHLO and in HELO.

### C-17
**Closed** in [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298)
(`e93c6ef2`). **AUTH PLAIN went with its initial response, however long**
(`SMTPSubmissionClient.cs:742`, `AuthPlainAsync`). RFC 4954 §4: "If use of the initial
response argument would cause the AUTH command to exceed this length, the client MUST NOT
use the initial response parameter (and instead proceed as defined in Section 5.1 of
[SASL])" - 512 octets with CR LF (RFC 5321 §4.5.3.1.4). A password of 400 octets makes an
AUTH line of 553. Test: `A_long_password_goes_without_an_initial_response`.

Fixed: when "AUTH PLAIN" and the response would pass 512 octets with CR LF, the response
follows the empty 334 challenge.

### C-18
**Closed** in [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298)
(`e93c6ef2`). **A SCRAM challenge that is no base64 was not cancelled**
(`SMTPSubmissionClient.cs:666`, `Convert.FromBase64String` of the server-first-message,
which throws on what is no base64 and skips white space; CRAM-MD5 at `:768` likewise).
RFC 4954 §4: "If the client cannot BASE64 decode any of the server's challenges, it MUST
cancel the authentication using the "*" response. In particular, servers and clients MUST
reject (and not ignore) any character not explicitly allowed by the BASE64 alphabet". The
FormatException ends the attempt with `ExceptionOccurred`, and the QUIT the client sends
next is what the server reads as the response to its challenge; a challenge with a space
in it is decoded as if it had none. Test: `A_challenge_that_is_no_base64_is_cancelled`,
two cases.

Fixed: the server-first-message of SCRAM-SHA-256 and the CRAM-MD5 challenge go through
`SaslBase64.Decode`, and what is no base64 is answered "*".

### C-19
**Closed** in [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305)
(`b25dfc4d`). **The submission client gave a REQUIRETLS message to a server without
REQUIRETLS** (`SMTPSubmissionClient.cs:1330`: a REQUIRETLS envelope asks for TLS, and
nothing else; `:1399`: the REQUIRETLS option goes on MAIL when the server offers it, and is
left out when it does not). RFC 8689 §4.3: "If TLS is to be required, it MUST do so by
negotiating STARTTLS and REQUIRETLS and including the REQUIRETLS option on the MAIL FROM
command, as is done for message relay"; §2: "Following the negotiation of STARTTLS, the
SMTP server MUST advertise in the subsequent EHLO response that it supports REQUIRETLS".
A server without REQUIRETLS takes the message inside TLS and relays it as it likes - in
cleartext, if its next hop offers no STARTTLS -, and the caller is told `ok`. Test:
`A_REQUIRETLS_message_goes_to_no_server_that_does_not_offer_REQUIRETLS`; guard:
`A_REQUIRETLS_message_goes_with_REQUIRETLS_on_MAIL`.

Fixed: a message that requires TLS goes to no server that does not offer REQUIRETLS inside
TLS - `failed`, and no MAIL; to one that does, with REQUIRETLS on MAIL.

### C-20
**Closed** in [Vanaheimr/Hermod#309](https://github.com/Vanaheimr/Hermod/pull/309)
(`330f192e`). **The submission client sent an internationalized message to a server without
SMTPUTF8** (`SMTPSubmissionClient.cs:1388`: SMTPUTF8 goes on MAIL when the server offers it
and the message needs it - and when the server does not, the message goes all the same,
without it). RFC 6531 §3.2: "If the SMTPUTF8 SMTP extension is not offered by the SMTP
server, the SMTPUTF8-aware SMTP client MUST NOT transmit an internationalized email address
and MUST NOT transmit a mail message containing internationalized mail headers"; §3.5: "An
SMTPUTF8-aware SMTP client MUST NOT send an internationalized message to an SMTP server that
does not support SMTPUTF8". "RCPT TO:<jörg@scripted.test>" goes in UTF-8 to a server that
never said it reads it - and so do "MAIL FROM:<jörg@client.example>", "RCPT
TO:<you@bücher.test>" (A-labels are "not considered to be internationalized", U-labels are)
and "Subject: Grüße aus Köln". Test: `No_server_without_SMTPUTF8_gets_an_internationalized_message`
- a recipient and a sender with a UTF-8 local-part, a recipient in U-labels, a Subject in
UTF-8; guard: `An_internationalized_message_goes_with_SMTPUTF8_to_a_server_that_offers_it`.

Fixed: a message that needs SMTPUTF8 - UTF-8 in an envelope address, a local-part or a
domain in U-labels, or in the header - goes to no server that does not offer it. It is a
permanent failure, `MailSentStatus.SmtpUtf8NotSupported`, decided before MAIL, and the
session ends with QUIT; there is no downgrade, which would break DKIM signatures over the
header.

### C-21
**Closed** in [Vanaheimr/Hermod#309](https://github.com/Vanaheimr/Hermod/pull/309)
(`330f192e`). **The submission client asked for SMTPUTF8 for an 8-bit body** (`SMTPSubmissionClient.cs:636`:
a message needs SMTPUTF8 when any character of it, the body's included, is not ASCII). RFC
6531 §3.4: "If the SMTPUTF8-aware SMTP client is aware that neither the envelope nor the
message being sent requires any of the SMTPUTF8 extension capabilities, it SHOULD NOT supply
the SMTPUTF8 parameter with the MAIL command"; §3.6 - an 8-bit body is BODY=8BITMIME's (RFC
6152). A message with an ASCII envelope and header and "Grüße aus Köln" in its UTF-8 body
goes with "BODY=8BITMIME SMTPUTF8"; a fix of C-20 that kept this test would refuse it to
every server without SMTPUTF8. Test: `An_8bit_body_alone_goes_without_SMTPUTF8`; guard:
`An_8bit_body_alone_goes_to_a_server_without_SMTPUTF8`.

Fixed: a message needs SMTPUTF8 for its envelope and its header section, not for its
body; an 8-bit body alone goes with BODY=8BITMIME, to a server without SMTPUTF8 too.

### C-22
**Closed** in [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311)
(`65a80bfd`). **ENVID went on MAIL as the caller gave it** (`DsnCommands.cs:67`: `ENVID={dsn.EnvId}`,
for the submission client, `SMTPSubmissionClient.cs:1429`, and for the relay,
`SMTPOutboundClient.cs:848`, when an application hands it a message by
`MailSender.SendDirectAsync`). RFC 3461 §4: "the esmtp-values for these parameters are
encoded as 'xtext'"; §4.4: "envid-parameter = 'ENVID=' xtext", "The ENVID parameter MAY be
up to 100 characters in length", and "the value of the ENVID parameter prior to encoding as
'xtext' MUST consist entirely of printable (graphic and white space) characters from the
US-ASCII repertoire". "order 42" goes as "ENVID=order 42" - "42" a parameter of its own, which
a server refuses -, "batch=7" as "ENVID=batch=7", which no esmtp-value is, "QQ+314159" as
"ENVID=QQ+314159", which decodes to "QQ14159"; 101 characters go as they are. And an
identifier with CR LF in it ends the MAIL command there: "x\r\nRCPT TO:<intruder@evil.test>"
gives the server a RCPT of its own, and the message a recipient its sender did not name - an
application that takes the identifier from its input lets that input add recipients. The
queue (`MailSender.SendAsync`) takes the same value into `QueuedMail.EnvId`, which is the
received xtext otherwise. Tests: `ENVID_goes_as_xtext` - a space, "=", "+" -,
`An_ENVID_with_a_line_break_is_no_command_of_its_own`, `No_ENVID_goes_longer_than_100_characters`;
for the relay `The_relay_gives_ENVID_as_xtext`, `An_ENVID_with_a_line_break_is_no_command_of_the_relay`;
guard: `An_ENVID_of_xchars_goes_as_it_is`.

Fixed: `DsnParameters.EnvId` is the identifier itself, and goes on MAIL as xtext. One that
cannot be an ENVID - empty, a character that is not printable US-ASCII, more than 100
characters as xtext - is refused before anything goes out: by the submission client as
`MailSentStatus.InvalidEnvelopeId`, before MAIL; by `MailSender.SendDirectAsync` as a
permanent failure for every recipient domain; by `MailSender.SendAsync` and `Queue` with an
`ArgumentException`. The queue keeps the xtext, and an ENVID received with a message is
relayed as it came (§5.2.1 (a): "with the same value").

### C-23
**Closed** in [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311)
(`65a80bfd`). **RET without NOTIFY and ENVID was left out** (`DsnParameters.cs:44`: a DSN is
"requested" with a NOTIFY other than NEVER or an ENVID; `DsnCommands.cs:56`: otherwise
MAIL goes without RET). RFC 3461 §4.3: "The RET esmtp-keyword on the extended MAIL command
specifies whether or not the message should be included in any failed DSN issued for this
message transmission"; §4.1: "the absence of a NOTIFY parameter in a RCPT command may be
interpreted as either NOTIFY=FAILURE or NOTIFY=FAILURE,DELAY" - a failed DSN comes without
NOTIFY too. A caller who asks for `DsnRet.Hdrs` alone, to keep the body out of a bounce,
gets it back whole if the server returns full messages. Tests: `RET_goes_without_NOTIFY_and_ENVID`,
for the relay `The_relay_gives_RET_without_NOTIFY_and_ENVID`; guard: `RET_goes_with_NOTIFY`.

Fixed: RET is a request of its own; MAIL has it whenever it was given and the server
offers DSN.

### C-24
**Closed** in [Vanaheimr/Hermod#311](https://github.com/Vanaheimr/Hermod/pull/311)
(`65a80bfd`). **NOTIFY=NEVER could not be asked for** (`DsnParameters.cs:44` and
`DsnCommands.cs:79`: `DsnNotify.Never` is no request, and RCPT goes without NOTIFY;
`DsnCommands.FormatNotify` writes "NEVER", but is never given it). RFC 3461 §4.1: "A NOTIFY
parameter value of 'NEVER' requests that a DSN not be returned to the sender under any
conditions" - and without NOTIFY the server sends the failed ones. A caller that asks for no
DSN at all - an automatic sender, whose bounces nobody reads - gets them all the same.
Tests: `NOTIFY_NEVER_goes_on_RCPT`, for the relay `The_relay_gives_NOTIFY_NEVER`; guard:
`A_message_that_asks_for_no_DSN_goes_without_DSN_parameters` - the default asks for
nothing, and goes without NOTIFY.

Fixed: `DsnParameters.Notify` is nullable - null is no NOTIFY, the server's default;
`DsnNotify.Never` goes as NOTIFY=NEVER on every RCPT. A queued message keeps an explicit
NEVER with each recipient, so the queue's own meaning of a message-wide Never, none given,
stays.

### C-25
**Closed** in [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) (`cd22515f`). **Binary data went as BODY=8BITMIME to a server that offers BINARYMIME**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1426`: a server that offers 8BITMIME is given
BODY=8BITMIME, whatever the message; `:1428`: BODY=BINARYMIME only to one that does not).
RFC 3030 §3: binary data is BODY=BINARYMIME - "The BINARYMIME service extension can only be
used with the "CHUNKING" service extension" -, and a server that takes it "agrees to preserve
all bits in each octet passed using the BDAT command"; RFC 6152 §3: 8BITMIME "DOES NOT
provide a means of transferring an object with the BINARY content-transfer-encoding". A
message with Content-Transfer-Encoding: binary - a line of 1200 octets, a NUL - goes as BDAT,
but declared 8-bit text: the server is never told that every octet is to be kept as it is.
Tests: `Binary_data_goes_as_BODY_BINARYMIME` - a line of 1200 octets, a NUL; guard:
`Eight_bit_text_goes_to_a_server_with_BINARYMIME`.

Fixed: binary data - a line of more than 998 octets, a NUL, `MessageOctets.IsBinary` - goes
as BDAT with BODY=BINARYMIME to a server that offers BINARYMIME and CHUNKING. 8-bit text
goes as BODY=8BITMIME, as before.

### C-26
**Closed** in [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) (`cd22515f`). **Binary data went to a server without BINARYMIME**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1374` to `:1376`: only octets above 127 are
looked for - not the length of a line, not a NUL; `:1570`: DATA, `:1548`: BDAT, either way).
RFC 3030 §3: to a server that does not offer BINARYMIME "the sender-SMTP MUST NOT, under any
circumstances, send binary data" - it converts the message, or "may treat this as a permanent
error"; RFC 2045 §2.7 and §2.8: 7bit and 8bit data are "relatively short lines with 998 octets or
less between CRLF line separation sequences", and no NULs; §2.9: binary data is "data where
any sequence of octets whatsoever is allowed". A line of 1200 octets, or a NUL, goes to a server that offers 8BITMIME
and no BINARYMIME, declared BODY=8BITMIME. A server that keeps to its 1000 octets a line (RFC
5321 §4.5.3.1.6) refuses the message or breaks the line; a NUL ends a C string. Tests:
`Binary_data_is_not_sent_to_a_server_without_BINARYMIME` - 8BITMIME alone, CHUNKING without
BINARYMIME, each with a line of 1200 octets and with a NUL; guard:
`A_line_of_998_octets_is_no_binary_data`.

Fixed: to a server that does not offer BINARYMIME and CHUNKING, binary data is not sent -
`MailSentStatus.BinaryNotSupported`, decided before MAIL. There is no conversion, which
would break the signatures over the content.

### C-27
**Closed** in [Vanaheimr/Hermod#377](https://github.com/Vanaheimr/Hermod/pull/377) (`5cd27ce2`). **Two recipients whose local-parts differed in case alone were one**
(`EMail/EMailEnvelop.cs:181` to `:186`: the recipients of a message - To, Cc and Bcc - are
made distinct by their address in lower case). RFC 5321 §2.4: "The local-part of a mailbox MUST
BE treated as case sensitive. Therefore, SMTP implementations MUST take care to preserve the
case of mailbox local-parts. In particular, for some hosts, the user "smith" is different from
the user "Smith"." Whether `Smith@scripted.test` and `smith@scripted.test` are one mailbox is
for the host of scripted.test to say; the client cannot know. A message to both gets one RCPT,
for the first - in To and Cc, in To and Bcc, twice in To: the other recipient gets nothing,
and nobody is told. The envelope is the one the submission client sends and `MailSender` queues
and sends, so the relay does the same with a message an application gives it. Tests:
`Recipients_that_differ_in_case_alone_are_two_recipients` - To and Cc, To and Bcc, both in To;
`A_message_for_recipients_that_differ_in_case_alone_goes_to_both` (`MailSender.SendDirectAsync`);
guards: `The_client_keeps_the_case_of_the_local_parts`,
`A_mailbox_whose_domain_differs_in_case_alone_is_one_recipient` ("Mailbox domains follow normal
DNS rules and are hence not case sensitive"), `A_message_keeps_the_case_of_its_local_parts`.

Fixed: the recipients are made distinct by `Idna.MailboxKey` - the local-part as it is written,
the domain in A-labels and lower case: `Smith@` and `smith@` are two recipients,
`smith@example.org` and `smith@EXAMPLE.org` one, the first as it is written.

### C-28
**Closed** in [Vanaheimr/Hermod#441](https://github.com/Vanaheimr/Hermod/pull/441) (`f8caa66f`). **A SCRAM server-first-message with m= was taken**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:682` to `:684`: the attributes of the
server-first-message are put into a dictionary, and only r=, s= and i= are looked up in it).
RFC 5802 §5.1: "m: This attribute is reserved for future extensibility. In this version of SCRAM,
its presence in a client or a server message MUST cause authentication failure when the
attribute is parsed by the other end"; §7: `server-first-message = [reserved-mext ","] nonce ","
salt "," iteration-count ["," extensions]`, `reserved-mext = "m=" 1*(value-char)` - "Reserved for
signaling mandatory extensions", and §5.1: "Mandatory extensions sent by one peer but not
understood by the other MUST cause authentication failure". A server-first-message of `m=ext,r=...,s=...,i=4096`
is answered with a proof, the client takes the server's signature, and the message is sent - to
a server that asked for an extension the client does not know. Test:
`A_server_first_message_with_m_does_not_authenticate` - m=ext, m=mandatory-x; guard:
`A_server_first_message_with_an_optional_extension_authenticates` - an x= after i=, as "Unknown
optional extensions MUST be ignored upon receipt".

Fixed: a server-first-message with m= ends the exchange; an optional extension after i= is still
ignored. A server-first-message the client does not answer with a proof - one with m=, one whose
nonce does not begin with the client's, one without s= or i= - is answered with "*" (RFC 4954
§4: "If the client wishes to cancel the authentication exchange, it issues a line with a single
"*""), where before the server's challenge was left without a response.

### C-29
**Closed** in [Vanaheimr/Hermod#448](https://github.com/Vanaheimr/Hermod/pull/448) (`c0345810`). **An envelope address with control characters went into MAIL and RCPT as it was**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1451`, `:1478`: "MAIL FROM:<" and "RCPT TO:<"
with the address between them; `EMail/Helpers/SimpleEMailAddress.cs:65`: `^<?([^@]+)@([^@\>]+)>?$`
takes any character but "@" before the "@", and any but "@" and ">" after it - CR and LF too).
RFC 5321 §4.1.2: "Systems MUST NOT define mailboxes in such a way as to require the use in SMTP of
non-ASCII characters (octets with the high order bit set to one) or ASCII "control characters"
(decimal value 0-31 and 127). These characters MUST NOT be used in MAIL or RCPT commands or other
commands that require mailbox names"; §2.3.8: "SMTP client implementations MUST NOT transmit
these characters except when they are intended as line terminators". A recipient
`you@scripted.test` CR LF `RCPT TO:<postmaster` is sent as `RCPT TO:<you@scripted.test` and
`RCPT TO:<postmaster>` - two commands, the second a recipient the application never named; so is
one with CR LF and the command in the local part, and a reverse-path `app@client.example` CR LF
`RCPT TO:<postmaster`. A bare LF ends the command early as well, a bare CR and an HT go into the
RCPT as they are. Whoever puts a recipient into the envelope - an address field of a web form -
adds recipients, and commands, of their own. No encoding carries a control character in a
mailbox: a Quoted-string does not either (qtextSMTP, quoted-pairSMTP are %d32-126). Test
(`SubmissionClientTests.Envelope`): `No_control_character_goes_into_MAIL_or_RCPT` - CR LF in the
domain, in the local part, in the reverse-path, a bare LF, a bare CR, an HT; guard:
`An_envelope_without_control_characters_is_sent`.

Fixed: the new `SmtpPath.HasControlCharacter` says whether a mailbox has one of decimal 0 to 31
or 127 in it. An envelope whose reverse-path or a recipient has one is the caller's error, as an
ENVID that cannot be one is: `MailSentStatus.InvalidEnvelopeAddress`, no MAIL, no RCPT, no retry,
and the address is not logged.

### C-30
**Closed** in [Vanaheimr/Hermod#452](https://github.com/Vanaheimr/Hermod/pull/452) (`b0f713bb`). **An EHLO the server refused inside TLS was taken for one**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1160`: the EHLO after the TLS handshake, its reply
put in place of the first one's; `:1180`, `:1185`: the reply read for the extensions it offers,
whatever its code - the first EHLO's reply is checked at `:1079` and `:1094`, this one is not).
RFC 3207 §4.2: "Upon completion of the TLS handshake, the SMTP protocol is reset to the initial
state (the state in SMTP after a server issues a 220 service ready greeting)", and "The client
SHOULD send an EHLO command as the first command after a successful TLS negotiation"; RFC 5321
§4.1.1.1: "In any event, a client MUST issue HELO or EHLO before starting a mail transaction";
§4.1.4: to an EHLO that "is not acceptable to the SMTP server, 501, 500, 502, or 550 failure
replies MUST be returned as appropriate. The SMTP server MUST stay in the same state after
transmitting these replies that it was in before the EHLO was received." A server that answers
the EHLO inside TLS with `554 5.7.1 Not you` has opened no session there - a 421 closes it, a 451
puts it off -, and the client sent `MAIL FROM:<app@client.example>`, RCPT and DATA all the same:
the message went in a session the server had refused, and to a server that keeps to §4.1.4 the
MAIL is out of sequence. Nor did the client send the HELO that §3.2 has it fall back to ("the
client SHOULD be able to fall back and send HELO"). Test (`SubmissionClientTests.EhloInTls`):
`No_mail_transaction_after_a_refused_EHLO_inside_TLS` - 554, 421, 451, 550 (with a HELO the server
accepted before it, a MAIL is fine); guard: `The_message_goes_after_an_accepted_EHLO_inside_TLS`.

Fixed: both EHLOs go through the same check. To 500, 501, 502, 504 and 550 the client falls back
to HELO, and the transaction follows an accepted HELO; to any other refusal, or a refused HELO, it
starts no mail transaction - inside TLS as before it.

### C-31
**Closed** in [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) (`3f5d8fd9`). **The SCRAM-SHA-256 client took an iteration count outside the grammar**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:696`: `Int32.TryParse(iterStr, out var
iterations)`, `NumberStyles.Integer` - a sign, white space before and after, leading zeros;
`:703`: `ScramSha256Client.SaltedPassword(Password, salt, iterations)`, PBKDF2, which throws for
a count below 1). RFC 5802 §7: `iteration-count = "i=" posit-number`, `posit-number = %x31-39
*DIGIT`, "A positive number". RFC 4954 §4: "A client response consists of a line containing a
[BASE64] encoded string. If the client wishes to cancel the authentication exchange, it issues a
line with a single "*"." A server-first-message with `i=+4096`, `i= 4096` or `i=04096` was taken
for 4096: the client answered with its proof, signed in and sent the message. To `i=0` and
`i=-1` the derivation threw, the send ended in `ExceptionOccurred`, and the line the server got
in answer to its challenge was `QUIT` - neither base64 nor "*". Tests:
`A_server_first_message_with_an_iteration_count_outside_the_grammar_does_not_authenticate` -
`+4096`, ` 4096`, `04096`, `0`, `-1`; guard:
`A_server_first_message_with_a_positive_iteration_count_authenticates` - 4096, 10000, 4097.

Fixed: i= must be a posit-number an `Int32` holds, and s= base64 of the SASL alphabet; a
server-first-message with anything else is answered with "*", as one with m= or a nonce not
of the client was.

### C-32
**Closed** in [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) (`26e50044`).
**The submission client did not see an internationalized message whose UTF-8 is in the
header fields of its body parts** (`SMTPSubmissionClient/SMTPSubmissionClient.cs:644`: the lines up
to the first empty one are looked at, the header section of the message and no more). RFC 6532
§3.7: a message is an internationalized one if "it contains 8-bit UTF-8 header values", or if "it
contains 8-bit UTF-8 values in the header fields of body parts"; such messages "MUST only be
transmitted as authorized by [RFC6531]". RFC 6531 §3.5: "An SMTPUTF8-aware SMTP client MUST NOT
send an internationalized message to an SMTP server that does not support SMTPUTF8"; §3.4: "If the
envelope or message being sent requires the capabilities of the SMTPUTF8 extension, the
SMTPUTF8-aware SMTP client MUST supply the SMTPUTF8 parameter with the MAIL command". An
attachment with `Content-Disposition: attachment; filename="Übung.txt"`, its name in UTF-8 as it
is, goes to a server that never said it reads such a header, and to one that did without the
parameter that tells it. RFC 6531 §3.6 has what a client needs to know it - to "parse all message
header fields and MIME header fields [RFC2045] in the message body" -, and adds that the
specification "does not require that the SMTPUTF8-aware SMTP client or server inspects the
message". Hermod does inspect it, though not all of it, and concludes that the message needs
nothing. `MimeAttachedMessage` looks at the parts too, since
E-28 (`EMail/Mime/MimeEntity.cs:504`). Test: `UTF_8_in_the_header_of_a_part_needs_SMTPUTF8` - the
file name of an attachment, the description of a part of a part, each to a server without SMTPUTF8
and to one with it; a client that encodes the field passes as well. Guard:
`UTF_8_in_the_text_of_a_part_needs_no_SMTPUTF8`, two cases - the UTF-8 text of a part, though it
reads like a header field, stays 8BITMIME's (C-21).

Fixed: `MimeMessage.HasUtf8InPartHeaders` walks the parts of a multipart message, parts of parts
included, and the client takes a message with UTF-8 in one of their header fields for an
internationalized one. ISO-8859-1 there is no UTF-8 and does not count, and the header of an
attached message is not looked at.

### C-33
**Closed** in [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) (`681fdc33`).
**The timer for a reply begins again with every piece of it**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:416`: `CancelAfter` for each read, in the loop that collects
a reply). RFC 5321 §4.5.3.2: "An SMTP client MUST provide a timeout mechanism. It MUST use per-command
timeouts rather than somehow trying to time the entire mail transaction"; "To implement this, a timer is
set for each SMTP command and for each buffer of the data transfer." A server that sends an octet, or one
more "250-" line, before each timer is over is waited for until the reply has 1 MiB: at an octet every
four minutes, with the default timer of five, that is years. `Send` without a `RequestTimeout` does not
return. Test: `The_timer_of_the_client_is_for_the_command`, five cases - a timer of 2 seconds, a reply
that takes 8, to the connection, EHLO, MAIL and the end of the data, by lines and by octets; the client
reports `ok`. Guard: `The_client_reads_a_reply_that_comes_in_pieces_in_time`, three cases.

Fixed: one deadline for the whole reply. `CommandTimeout`, and the timer of the end of the data, are now
the most a reply may take, not the longest pause in it.

### C-34
**Closed** in [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) (`681fdc33`).
**A message sent by BDAT has the time of one command, whatever its size**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1629`: the message is one write, and `:328` sets
`CommandTimeout` for all of it). RFC 5321 §4.5.3.2: "a timer is set for each SMTP command and for each
buffer of the data transfer. The latter means that the overall timeout is inherently proportional to the
size of the message"; §4.5.3.2.5: the timer of a data block is for "each TCP SEND call transmitting a
chunk of data". On Linux the write waits for the server: with the default of 5 minutes, a message of
25 MB needs an uplink of about 0.7 Mbit/s. Windows buffers a single write whole, whatever its size; there
the timer of the end of the data, 10 minutes, runs while the message is still on its way, and half of
that uplink will do. Below it, the client gives up on a server that offers CHUNKING, and does so again at
every try. The same message goes through to a server without CHUNKING, since DATA is
written line by line; the relay writes blocks of 64 KiB, each with its own timer (O-13). Test:
`A_large_message_may_take_longer_than_the_timer_of_a_command` - 36 MiB, a server that takes 128 KiB at a
time, a timer of 3 seconds, and of 10 for the end of the data; BDAT fails, DATA is the guard. Guard:
`A_server_that_stops_taking_the_message_is_given_up_on`, by BDAT and by DATA.

Fixed: the message is written in blocks of 64 KiB, each with its own timer.

### C-35
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Neither `MailSender.cs` nor `SMTPSubmissionClient.cs` looks for the field.** A SHOULD NOT - RFC 5321
§4.4: "A message-originating SMTP system SHOULD NOT send a message that already contains a Return-path header
field." A message from a mailbox that is sent on has the one of its first sender, no relay may take it out, and
where the last server does not, the message says twice where its bounces go. Test:
`A_message_is_sent_without_the_Return_Path_it_was_received_with`, ten of fifteen cases. Guards: a message
without one, and a body that has the words.

Fixed: `MailSender` and `SMTPSubmissionClient` leave the Return-Path fields of the header section out. A message
given as octets is sent as it is, but for that.

### C-36
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`Recipients.Where(recipient => recipient.Contains('@'))`** (`MailSender.cs:191`). No requirement on
a library - RFC 5321 §2.1 has a client "transfer mail messages to one or more SMTP servers, or report its
failure to do so". Of two recipients one gets the message, and the application is told that all is well. Test:
`A_recipient_without_a_domain_is_not_passed_over_in_silence`, two of four cases. Guards: recipients with a
domain.

Fixed: `SendAsync` throws an `ArgumentException` that names the recipient, before anything is queued.

### C-37
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The line is compared as a whole** (`SMTPSubmissionClient/SMTPSubmissionClient.cs:1353`). RFC 6531
§3.1: "The SMTPUTF8-aware SMTP client MUST ignore any parameters if they appear for this keyword; that is, the
SMTPUTF8-aware SMTP client MUST behave as if the parameters do not appear". No server sends one today; the first
that does gets no internationalized mail. Test: `Parameters_behind_SMTPUTF8_are_ignored`. Guard:
`Another_keyword_that_begins_the_same_is_another_one`.

Fixed: what follows the keyword is ignored.

### C-38
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**What [S-111](#s-111) is for the server**: the connection is closed below TLS, by the TLS client all
clients of Hermod have in common (`../TCP/TCPClient/`). Test: `A_client_ends_tls_with_an_alert`, the case of the
submission client.

Fixed: `ATLSClient` sends the alert, and so does every TLS client of Hermod, those of HTTP, WebSocket, DNS and
Modbus as well.

### C-41
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The count goes into PBKDF2 as it came** (`SMTPSubmissionClient/SMTPSubmissionClient.cs:725`), up to
what an Int32 holds, and no timeout and no cancellation reaches the computation. No requirement - RFC 5802 §9:
"A hostile server can perform a computational denial-of-service attack on clients by sending a big iteration
count value". With two thousand million iterations a thread is busy for minutes, whatever the caller allowed.
Test: `A_server_first_message_with_a_huge_iteration_count_is_cancelled`. Guard:
`A_server_first_message_with_600000_iterations_authenticates`.

Fixed: a count of more than 10 million ends the exchange, and nobody waits for the computation of a smaller one
longer than the timeout or the cancellation allows.

### C-39
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The client prepares the password, and the name not**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:686`). A SHOULD - RFC 5802 §5.1, n: "Before sending the username
to the server, the client SHOULD prepare the username using the "SASLprep" profile [RFC4013]". A server that
compares what it gets does not know "Joaquín" typed on a Mac. Test: `Scram_prepares_the_user_name`, three of its
five cases.

Fixed with [C-45](#c-45): the name is prepared once, for every mechanism.

### C-40
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**MAIL and every RCPT are written before the first reply is read**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1593`). RFC 2920 §3.1: "client SMTP implementations MUST also
check the TCP window size and make sure that each group of commands fits entirely within the window", when they
cannot send without blocking, and "Failure to perform this check can lead to deadlock conditions". With some
thousand recipients the replies fill the buffers in one direction, then the commands those in the other, and the
message ends in a timeout, each time. Test: `A_group_of_commands_larger_than_the_window_is_sent`, one of its two
cases.

Fixed: the replies are read while the group is still being sent.

### C-44
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The client takes the first mechanism of its list, and no other after it**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1377`). A SHOULD - RFC 4954 §6, 534: "the selected authentication
mechanism is weaker than server policy permits for that user. The client SHOULD retry with a new authentication
mechanism"; and 432: "the user needs to transition to the selected authentication mechanism. This is typically
done by authenticating once using the [PLAIN] authentication mechanism". A server that has the keys of SCRAM for
some accounts alone answers 432 for the others, and they cannot sign in, though PLAIN is offered over TLS. Test:
`A_mechanism_the_server_refuses_is_followed_by_another`, three of its four cases.

Fixed: after 432, 504 and 534 the next mechanism is tried. Never after a wrong password: a server that locks
accounts counts the attempts.

### C-42
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The result of AUTH is yes or no, and its reply is dropped**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1384`): `InvalidLogin`, with no code. A SHOULD - RFC 4954 §6,
454: "The client SHOULD NOT prompt the user for another password in this case, and should instead notify the
user of server failure". A program that is told so asks for another password, or locks the account. Test:
`An_authentication_that_fails_says_why`, one of its two cases.

Fixed: a 4yz other than 432 is `MailSentStatus.AuthenticationUnavailable`, and the result has the reply.

### C-43
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The Bcc field is taken out, and nothing is put in its place**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1422`). A SHOULD - RFC 5321 Appendix B: "the remaining header
fields SHOULD be checked to verify that at least one TO, CC, or BCC header field remains. If none do, then a BCC
header field with no additional information SHOULD be inserted". RFC 5322 has no destination field as required,
but filters count its absence against a message. Test:
`A_message_to_blind_copies_alone_goes_with_an_empty_Bcc_field`, the case of the client. Guard:
`A_blind_copy_beside_a_To_field_leaves_the_To_field_alone`.

Fixed: an empty Bcc field is put at the end of the header section when no To, Cc or Bcc is left.

### C-45
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Only SCRAM prepares the name** (`SMTPSubmissionClient/SMTPSubmissionClient.cs:796`, `:812`). A
SHOULD - RFC 4954 §4: "both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep]
algorithm to prepare these names for transmission or comparison". The server of Hermod prepares what it gets,
and so the two get on; a server that compares the octets knows nobody of that name. Test:
`PLAIN_and_LOGIN_prepare_the_user_name`, two of its four cases.

Fixed: the name goes as SASLprep prepares it, and one SASLprep prohibits as it was typed.

### C-46
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The attributes are put into a dictionary, which takes each name once**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:703`). RFC 5802 §5.1: "Unknown optional extensions MUST be
ignored upon receipt", and by §7 there may be any number of them. The send ends with `ExceptionOccurred`. No
server is known that does this. Test: `Optional_extensions_are_ignored_however_often_they_come`, two of its
three cases.

Fixed: the first attribute of a name counts, and what comes after it is ignored.

### C-47
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The reply is put into the text of an exception, and only the log sees it**
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:1602`, `:1617`, `:1655`, `:1665`, `:1678`, caught at `:1721`):
`ExceptionOccurred`, without a code and without the text of the server. RFC 5321 §4.2: "An SMTP client MUST
determine its actions only by the reply code". After a 452 the message is to be sent again, after a 554 it is
not to be sent again unchanged; the program that called the client cannot know which it was, and a mailbox that
is full looks like an error of the program. The replies to RCPT are in the result. Test:
`The_result_is_what_the_server_answered`, its four cases. Guards:
`Each_recipient_has_the_outcome_the_server_answered` and
`Each_recipient_is_reported_or_waits_as_the_server_answered` for the relay,
`Every_order_of_commands_is_answered_as_the_model_has_it` for the server.

Fixed: the status is `ExceptionOccurred` as before, and the result has the reply that refused the message.

### C-48
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The client takes the default of every TLS client of Hermod, TLS 1.3 alone**
(`../TLS/TLSDefaults.cs:61`; on macOS TLS 1.2 as well), and its constructor has no parameter for another
(`SMTPSubmissionClient/SMTPSubmissionClient.cs:164`). RFC 9325 §3.1.1: "Implementations MUST support TLS 1.2";
RFC 8314 would be content: "MUAs MUST implement TLS 1.2 [RFC5246] or later". The server and the relay speak
both. The handshake fails, and the message is not sent. With TLS 1.2 comes what T-27 is about: tried with both
versions on Windows, the client gives its password away over `TLS_RSA_WITH_AES_128_GCM_SHA256`. Test:
`The_submission_client_signs_in_to_a_server_of_TLS_1_2`. Guard, for the fix:
`No_password_in_a_session_with_RSA_key_transport`.

Fixed: the submission client takes TLS 1.2 as well. A session with RSA key transport, or in CBC mode without
encrypt-then-MAC, ends before the client has said anything in it: `TLSUnavailable`.

### C-49
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`UseIPv6` is false when nobody says anything** (`SMTPSubmissionClient/SMTPSubmissionClient.cs:170`),
and the AAAA record is not asked for. RFC 6540 §2: "New and updated IP networking implementations should support
IPv4 and IPv6 coexistence (dual-stack), but must not require IPv4 for proper and complete function" - a best
practice, in small letters. With `UseIPv6: true` the client can; the result says `NoIPAddressFound`, and not
why. Test: `The_server_is_reached_at_the_addresses_it_has`, the case of the AAAA record alone; the others are
the guards.

Fixed: `UseIPv6` is true unless the caller says otherwise.

### C-50
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`NullMailer` keeps what was sent under its Message-ID, and adds it**
(`SMTPSubmissionClient/NullMailer.cs:231`): the second time the result is `ExceptionOccurred`. The submission
client it stands in for sends a message as often as it is told to. No requirement. Test:
`A_message_may_be_sent_twice`. Guard: `What_was_sent_is_kept_until_it_is_cleared`.

Fixed: it keeps a list, and has a mail as often as it was sent.

### C-51
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The command that carries the credentials is logged as it is sent** (`SMTPSubmissionClient.cs:366`),
in base64. RFC 4616 §5 has PLAIN rely on "a lower-level security layer to protect the user's password", and says
nothing of a log. The server writes "(credentials)" there. Test: `The_password_is_not_in_the_log`, two cases;
SCRAM-SHA-256 is the guard.

Fixed: "AUTH PLAIN ***" is in the log, and "***" for the lines after it.

### C-52
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**A greeting of 421 or 554 is `MailSentStatus.InvalidLogin`** (`SMTPSubmissionClient.cs:1874`), before
the client has shown one. RFC 5321 §3.1 has the 554 in place of the 220, §4.2.3 "421 <domain> Service not
available, closing transmission channel". A program that believes the result asks its user for another password.
Test: `A_server_that_greets_with_a_refusal_says_nothing_of_the_login`. Guard:
`A_login_the_server_refuses_is_an_invalid_login`.

Fixed: `MailSentStatus.ServiceUnavailable`, with the reply of the server in the result.

### C-53
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The time a message waits for the one before it ends in `failed`** (`SMTPSubmissionClient.cs:1194`),
without a reason; RFC 5321 §4.5.3.2.6 gives the end of data ten minutes, so the one before may take that long.
No requirement. Test: `A_message_that_waited_for_another_one_too_long_has_timed_out`; its other case is the
guard.

Fixed: `MailSentStatus.Timeout`.

### C-54
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**After DATA, each line is a command of its own** (`SMTPSubmissionClient.cs:644`): a write, a flush, a
record of TLS. A text of 3,000 short lines was 2.2 times as long on the wire. No requirement; RFC 5321
§4.5.3.2.5 speaks of a "TCP SEND call transmitting a chunk of data". As BDAT a message goes in blocks. Test:
`A_message_goes_out_in_blocks`; the case with BDAT is the guard.

Fixed: the message and the "." that ends it are written at once.

### C-55
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The lines after DATA are logged as commands** (`SMTPSubmissionClient.cs:644`, `:366`): who turns the
trace on to see why a mail is not sent has the text of every mail in the log. A message sent as BDAT is not in
it. No requirement. Test: `The_text_of_a_message_is_not_in_the_log`; the case with BDAT is the guard.

Fixed: the log has the number of its octets.

---

## Outbound client (`SMTPOutboundClient`)

Tested through the public way in - `MailSender.SendDirectAsync`, and for O-2 the
`QueueProcessor` with its `BounceHandler` - against a scripted server set as smart
host (`OutboundClientTests`), and against Postfix (`PostfixTests`).

### O-1
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**Every reply but EHLO's was read as one line** (`ReadResponseAsync`, `:569`, one
`ReadLineAsync`). RFC 5321 §4.2.1 allows any reply to have several lines, and large
providers send their refusals that way ("550-5.1.1 The email account that you tried
to reach does not exist. ... 550 5.1.1 ..."). The client takes the first line as the
reply and the second as the reply to its next command: a multi-line greeting makes
EHLO look refused, a multi-line RCPT refusal answers the next RCPT. Tests:
`OutboundClientTests.A_multi_line_reply_is_read_whole` (greeting, MAIL, RCPT, DATA)
and `A_multi_line_refusal_does_not_shift_the_replies`; a multi-line end-of-data
reply goes unnoticed (QUIT is next) and is a guard.

Fixed: `SMTPConnection` reads every reply to its final line and keeps all lines;
the text of a multi-line refusal stays whole in `SendResult.ResponseText`.

### O-2
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**A recipient the next hop refused disappeared** (`TrySendToMxAsync`, `:410`ff, and
`QueueProcessor.HandleDeliveryResultAsync`). A refused RCPT is logged and skipped;
if any recipient was accepted the delivery is a `Success`, and the queue marks the
message delivered. The refused recipient gets no bounce, a 4xx-refused one is never
tried again. RFC 5321 §6.1: a relay that accepted a message "MUST NOT lose the
message", and must report a failure to the sender. Tests:
`OutboundClientTests.A_recipient_refused_by_the_next_hop_is_bounced`,
`A_recipient_refused_for_now_is_retried`.

Fixed: `SendResult.Recipients` carries every RCPT reply; on a mixed outcome the
queue delivers for those accepted, bounces each refused recipient on its own, and
queues those refused for now as a copy for them alone.

### O-3
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**No SMTPUTF8, no BODY=8BITMIME** on MAIL (`:400`ff build only DSN and MT-PRIORITY
parameters). A message with a non-ASCII address goes out without SMTPUTF8 - a strict
next hop (Hermod itself since S-12, behind Postfix) refuses it with 553 5.6.7 - and
8-bit content goes out undeclared, also to a server without 8BITMIME (RFC 6152 §3,
RFC 6531 §3.2: the message must not be handed to a server that cannot take it).
Tests: four in `OutboundClientTests`, two in `PostfixTests`.

Fixed: SMTPUTF8 and BODY=8BITMIME are declared; a next hop without what the message
needs gets nothing - 553 5.6.7 or 554 5.6.3. No 7-bit conversion, as for C-4.

### O-4
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**REQUIRETLS was not passed on.** S-14 made the queue carry it and the client insist
on TLS, but MAIL goes out without the REQUIRETLS parameter, and the next hop is not
asked whether it supports it (RFC 8689 §4.2.1: without it the message is not to be
sent on). Its test needed TLS to the scripted server, which the client validated strictly
once TLS was required - against the system's trust store.

Fixed: REQUIRETLS on MAIL, and 550 5.7.30 for a next hop without it.
`SmtpOutboundConfig.RemoteCertificateValidator` decides on a certificate where the
operator's trust is not the system's; the tests use it for their self-signed one.
Tests: `A_REQUIRETLS_message_goes_over_TLS_with_REQUIRETLS`,
`A_REQUIRETLS_message_is_not_sent_to_a_next_hop_without_REQUIRETLS`.

### O-5
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**`ReadTimeoutMs` had no effect** (`:258`ff: it is set as the socket's
`ReceiveTimeout`, which asynchronous reads ignore). A next hop that accepts the
connection and then says nothing holds the delivery - and a queue worker - until the
caller's token fires; for the queue that is never. RFC 5321 §4.5.3.2 gives a client
its timeouts. Test: `A_silent_server_is_given_up_on_after_the_read_timeout`.

Fixed: every read and write is bounded by its timeout - a `TimeoutException`, a
temporary failure.

### O-6
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**A failed delivery ended without QUIT** - as C-8 was for the submission client: only
the success path says it. Tests: three cases of `A_failed_relay_ends_with_QUIT`.

Fixed: QUIT in the session's `finally`, whenever the session can still carry it.

### O-7
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**EHLO keywords were matched as substrings** (`:315`, `:397`f: `Contains("STARTTLS")`,
`Contains("DSN")`, `Contains("MT-PRIORITY")`, and `AUTH`/`PLAIN` likewise): a server
named `dsn.example` "offers" DSN and gets RET/ENVID/NOTIFY it never advertised (a
strict server answers 555). Test: `A_server_named_dsn_does_not_get_DSN_parameters`.

Fixed: `Extensions` reads the EHLO reply keyword by keyword, case-insensitively.

### O-8
**Closed** in [Vanaheimr/Hermod#130](https://github.com/Vanaheimr/Hermod/pull/130) (`d581a8d9`).
**HELO after any EHLO refusal** (`:302`): also after 421, which ends the session.
RFC 5321 §3.2 has HELO as the fallback for a server that does not know EHLO.
Test: `A_421_to_EHLO_is_not_answered_with_HELO`.

Fixed: HELO after 500, 501, 502, 504 and 550 only.

The eighth round's routing tests (`OutboundClientTests.Routing.cs`) deliver through MX records of the test's DNS. The client connects to MX hosts on port 25, which no test can listen on; what it does is seen in its DNS queries - it asks for the addresses of a host when it is about to connect to it, and only then. Covered without a finding: a domain without MX records is its own MX. The null MX of RFC
7505, "MX 0 ." (`OutboundClientTests.NullMx.cs`), also without a finding: a domain that
publishes it is a permanent failure at the first attempt, 556 5.1.10 (§4.1), and neither "."
nor the domain itself is looked up to connect to (§3, RFC 5321 §5.1); a relayed message for it
bounces at its first attempt - Action failed, Status 5.1.10, no Remote-MTA -; and a bounce to a
sender whose domain publishes it fails at its first attempt, with no notification about it (RFC
5321 §3.6.3).

### O-9
**Closed** in [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280)
(`570cb059`). **A temporary error of the MX lookup sent the message to the domain's own
address** (`SMTPOutboundClient.cs:162`, `:793` to `:813`, `:175` to `:179`):
`ResolveMxAsync` catches every error and returns no MX records, which the caller takes for
a domain without MX: the implicit MX, the domain's own address. RFC 5321 §5.1: "If a
temporary error is returned, the message MUST be queued and retried later"; the implicit
MX "applies only if there are no MX records present". A SERVFAIL or a timeout of the MX
lookup sends the mail to whatever the domain's name points at - a web server, or one that
takes mail it should not. Test: `A_temporary_error_of_the_MX_lookup_queues_the_message`,
two cases; `A_domain_without_MX_records_is_its_own_MX` is the guard.

Fixed: A failed MX lookup - an RCODE other than 0 or 3, a timeout, an exception - is
`TempFail` 451 4.4.3; the implicit MX is for an answer without MX records only.

### O-10
**Closed** in [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280)
(`570cb059`). **A domain that did not exist, or whose MX hosts did not, was retried**
(`:175` to `:179`, `:253` to `:268`): an NXDOMAIN is "no MX records", the implicit MX has
no address, and the delivery ends `TempFail`, "All MX hosts unreachable" - as does a
domain whose only MX host does not exist. RFC 5321 §5.1: "If a non-existent domain error
is returned, this situation MUST be reported as an error"; "If MX records are present, but
none of them are usable, or the implicit MX is unusable, this situation MUST be reported
as an error." The sender of a mistyped address learns of it when the queue gives up, days
later, not at once - RFC 7505 §4.1 makes the same point for the null MX, which Hermod
bounces at once. Test: `A_domain_that_cannot_be_reached_is_a_permanent_failure`, two
cases.

Fixed: NXDOMAIN is `PermFail` 550 5.1.2. A host without an address has its A and AAAA
lookups asked once more: when both answered without a record or with NXDOMAIN, it is
unusable, and when every MX host is - or is not public - the delivery is `PermFail` 550
5.4.4; a lookup that failed still means `TempFail`.

### O-11
**Closed** in [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280)
(`570cb059`). **MX hosts of the same preference were always tried in the order of the
answer** (`:207`, `OrderBy`, a stable sort): RFC 5321 §5.1: "If there are multiple
destinations with the same preference and there is no clear reason to favor one (e.g., by
recognition of an easily reached address), then the sender-SMTP MUST randomize them to
spread the load across multiple mail exchangers for a specific organization." Test:
`MX_hosts_of_the_same_preference_are_tried_in_random_order` - a.route.test first in each
of sixteen deliveries.

Fixed: sorted by preference and, within one, at random.

### O-12
**Closed** in [Vanaheimr/Hermod#280](https://github.com/Vanaheimr/Hermod/pull/280)
(`570cb059`). **The relay sent to itself, and to MX hosts behind itself** (`:207`): the MX
list is not looked at for the relay's own name. RFC 5321 §5.1: the relay "MUST then
inspect the list for any of the names or addresses by which it might be known in mail
transactions. If a matching record is found, all records at that preference level and
higher-numbered ones MUST be discarded from consideration. If there are no records left at
that point, it is an error condition, and the message MUST be returned as undeliverable."
A Hermod that is a backup MX of a domain hands the message to itself, or to backups behind
itself, instead of only to the better MX hosts; one that a domain's MX points at by
mistake loops. Test: `The_relay_does_not_send_to_itself_or_behind_itself`, three cases:
its name the only MX, the best MX with a backup behind it, a backup behind a better one.

Fixed: MX records naming `LocalHostname` drop their preference level and all higher ones;
with none left, `PermFail` 550 5.4.6.

### O-13
**Closed** in [Vanaheimr/Hermod#289](https://github.com/Vanaheimr/Hermod/pull/289)
(`407ac0c9`). **The relay waited 60 seconds for the reply to the end of data**
(`SmtpOutboundConfig.cs:38`, `ReadTimeoutMs = 60_000`, for every reply): RFC 5321
§4.5.3.2: "the minimum per-command timeout values SHOULD be as follows" - 5 minutes for
the greeting, MAIL and RCPT, 2 for DATA, 3 for each data block, and §4.5.3.2.6, DATA
Termination: 10 minutes, "A spurious timeout at this point would be very wasteful and
would typically result in delivery of multiple copies of the message, since it has been
successfully sent and the server has accepted responsibility for delivery." A next hop
that takes 61 seconds - a content filter, a slow disk - has the message; Hermod counts a
temporary failure and sends it again at the next retry. Test:
`A_next_hop_that_takes_a_minute_for_the_end_of_data_is_waited_for`.

Fixed: `ReadTimeoutMs` is 5 minutes, `WriteTimeoutMs` 3 minutes for each block of 64 KiB,
and the reply to the end of data has `DataTerminationTimeoutMs`, 10 minutes.

### O-14
**Closed** in [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290)
(`8ac4ccb1`). **The ORCPT the relay wrote was no xtext** (`DsnCommands.cs:76` to `:96`,
both `RcptToParams`): for a relayed recipient that came without ORCPT it writes
"ORCPT=rfc822;" and the address as it is, to every next hop that offers DSN, NOTIFY or
not; for a message of Hermod's own with a DSN request likewise. RFC 3461 §4.2:
original-recipient-address = addr-type ";" xtext; §4: xchar is "!" to "~" except "+" and
"=", which are "+2B" and "+3D". So "you+tag@sink.example" - an address with a tag, as
millions are - goes out as "ORCPT=rfc822;you+tag@sink.example", and Postfix answers "501
5.5.4 Error: Bad ORCPT parameter syntax": the recipient is refused, the message bounces.
Tests: `The_ORCPT_the_relay_writes_is_xtext` ("+", "="),
`The_ORCPT_of_an_own_message_is_xtext`, and through a real Postfix
`A_recipient_with_a_plus_reaches_the_next_hop_through_Postfix_with_DSN` (interop);
`A_received_ORCPT_is_relayed_as_it_came` is the guard.

Fixed: `DsnCommands.OriginalRecipientOf` writes an ASCII address as "rfc822;" and its
xtext, one with UTF-8 in it as "utf-8;" with "\x{HEXPOINT}" for what QCHAR is not - for
the UTF-8 too unless the transaction is SMTPUTF8; a received ORCPT goes on as it came, its
UTF-8 escaped for a transaction that is not SMTPUTF8.

### O-15
**Closed** in [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293)
(`bf31d448`). **A reply code was read by its exact value** (`SMTPOutboundClient.cs:688`:
MAIL is 250, `:729`: DATA is 354, and anything else goes to `ParseResponse`, `:1040`,
which reads the first digit). RFC 5321 §4.2.1: "a sender-SMTP MUST be prepared to handle
codes not specified in this document and MUST do so by interpreting the first digit
only." So a 252 to MAIL - a positive completion, "proceed as planned" - leaves the
transaction, and `ParseResponse` turns it into a `Success`: no RCPT, no DATA, QUIT, and
the queue marks the message delivered. The message is lost, and nobody learns of it. A
350 to DATA is a temporary failure, the message sent again and again until it is given up
on. RCPT and the end of data are read by the first digit already. Tests:
`MAIL_answered_with_another_2yz_goes_on_to_the_message`,
`DATA_answered_with_another_3yz_sends_the_message`;
`RCPT_answered_with_another_2yz_accepts_the_recipient`,
`The_end_of_data_answered_with_another_2yz_is_a_delivery` and
`A_code_without_text_is_read` (four cases, §4.2) are the guards.

Fixed: the greeting, EHLO, STARTTLS, MAIL, DATA and AUTH are read by their first digit; a
reply of the wrong kind - a 3yz to MAIL, a 2yz to DATA - is a refusal, permanent if it is
5yz and temporary otherwise, and never a delivery.

### O-16
**Closed** in [Vanaheimr/Hermod#293](https://github.com/Vanaheimr/Hermod/pull/293)
(`bf31d448`). **552 to RCPT bounced the recipient** (`SendResult.cs:48` to `:53`,
`RecipientOutcome.Status`: 5yz is `PermFail`, and `QueueProcessor` bounces it). RFC 5321
§4.5.3.1.10: "RFC 821 [1] incorrectly listed the error where an SMTP server exhausts its
implementation limit on the number of RCPT commands ("too many recipients") as having
reply code 552. The correct reply code for this condition is 452. Clients SHOULD treat a
552 code in this case as a temporary, rather than permanent, failure so the logic below
works" - the logic of sending those recipients in a later transaction, at least 100 at a
time. A next hop that still answers as RFC 821 did - "552 5.5.3 Too many recipients" (RFC
3463 §3.6: X.5.3, "Too many recipients"), or a bare 552 after other recipients were
accepted - has the recipients past its limit bounced to the sender, who sent nothing
wrong. Tests: `A_recipient_refused_with_552_too_many_recipients_is_retried_not_bounced`,
`A_recipient_refused_with_a_bare_552_after_others_were_accepted_is_retried`;
`A_recipient_refused_with_550_is_still_bounced` is the guard.

Fixed: `RecipientOutcome.Status` takes a 552 with X.5.3, or with no enhanced status code,
for a temporary failure, and the recipient is tried again in a later transaction; a 552
with another enhanced code - 5.2.2, the mailbox is full - is still bounced.

### O-17
**Closed** in [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294)
(`78d89917`). **A recipient domain in U-labels was never delivered to**
(`SMTPOutboundClient.cs:878`, `DomainName.Parse(domain)` of the domain as it is;
`MtaStsResolver.cs:225`, "_mta-sts." and the domain as it is). RFC 6531 §3.2: "Any domain
name to be looked up in the DNS MUST conform to and be processed as specified for
Internationalizing Domain Names in Applications (IDNA) [RFC5890]. When doing lookups, the
SMTPUTF8-aware SMTP client or server MUST either use a Unicode-aware DNS library, or
transform the internationalized domain name to A-label form". The MX lookup of
"bücher.test" fails ("451 4.4.3 The MX lookup of bücher.test failed; the message is
queued"), the MTA-STS record is asked for as "_mta-sts.bücher.test", and the message is
retried for five days and then bounced - mail to "you@bücher.test", which an SMTPUTF8
client writes so (RFC 6531 §3.7), never arrives. Tests:
`The_MX_hosts_of_a_domain_in_U_labels_are_those_of_its_A_labels`,
`Every_DNS_query_for_a_domain_in_U_labels_is_in_A_labels`;
`The_MX_hosts_of_a_domain_in_A_labels_are_found` is the guard.

Fixed: the relay converts the target domain, and a smart host, to A-labels before
anything else: the MX, MTA-STS and address lookups use them, and the relay knows itself
among the MX hosts by its A-labels.

### O-18
**Closed** in [Vanaheimr/Hermod#294](https://github.com/Vanaheimr/Hermod/pull/294)
(`78d89917`). **A relay named in U-labels said EHLO with them**
(`SMTPOutboundClient.cs:492`, `:603`: "EHLO " and `LocalHostname` as it is): "EHLO
relais.bücher.test", in UTF-8. RFC 6531 §3.7.1: the client "MUST send only ASCII (LDH
label or A-label [RFC5890]) domains in the EHLO command." Test:
`The_relay_says_EHLO_with_its_name_in_A_labels`.

Fixed: EHLO and HELO carry the A-labels of `LocalHostname`.

### O-19
**Closed** in [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298)
(`e93c6ef2`). **The relay signed in to its smart host and left AUTH=<> out of MAIL FROM**
(`SMTPOutboundClient.cs:682`, `DsnCommands.MailFrom` at `DsnCommands.cs:176`: no AUTH
parameter, ever). RFC 4954 §5: "If the server does not sufficiently trust the
authenticated identity of the client, or if the client is not authenticated, then the
server MUST behave as if the AUTH=<> parameter was supplied", and "If an AUTH=<>
parameter was supplied, either explicitly or due to the requirement in the previous
paragraph, then the server MUST supply the AUTH=<> parameter when relaying the message to
any server which it has authenticated to using the AUTH extension." Without it the smart
host takes the message for one submitted by the account the relay signed in with ("The
server MUST NOT treat the message as having been originally submitted by the
authenticated identity" is what AUTH=<> asks of it): a message forwarded from anybody, a
bounce, mail of an unauthenticated client - all of it the account's own. Test:
`A_message_relayed_through_a_smart_host_signed_in_to_carries_AUTH_empty`, two cases: from
a client that did not authenticate, with AUTH=<> from the client;
`A_next_hop_without_AUTH_gets_no_AUTH_parameter` is the guard.

Fixed: a message through a smart host the relay signed in to goes with "AUTH=<>" - the
relay vouches for no submitter; one to a next hop it did not sign in to goes without.

### O-20
**Closed** in [Vanaheimr/Hermod#298](https://github.com/Vanaheimr/Hermod/pull/298)
(`e93c6ef2`). **AUTH PLAIN went with its initial response, however long**
(`SMTPOutboundClient.cs:815`: "AUTH PLAIN " and the base64 of the credentials, always).
RFC 4954 §4: "Note that the AUTH command is still subject to the line length limitations
defined in [SMTP]. If use of the initial response argument would cause the AUTH command
to exceed this length, the client MUST NOT use the initial response parameter (and
instead proceed as defined in Section 5.1 of [SASL])" - RFC 5321 §4.5.3.1.4: 512 octets
with CR LF. A password of 400 octets - a token, a generated one - makes an AUTH line of
565, which a smart host that keeps to 512 refuses or cuts. Test:
`A_long_password_goes_to_the_smart_host_without_an_initial_response`.

Fixed: when "AUTH PLAIN" and the response would pass 512 octets with CR LF, the response
follows the empty 334 challenge.

### O-21
**Closed** in [Vanaheimr/Hermod#301](https://github.com/Vanaheimr/Hermod/pull/301)
(`2e477d77`). **A 554 or 521 greeting of the first MX host bounced the message**
(`SMTPOutboundClient.cs:495`: a greeting that is not 2yz is the result of the attempt;
`:288`: a permanent failure ends the delivery, "don't try other MX hosts"). RFC 5321
§5.1: "To provide reliable mail transmission, the SMTP client MUST be able to try (and
retry) each of the relevant addresses in this list in order, until a delivery attempt
succeeds"; §3.1: with a 554 greeting a server will "formally reject a mail session" -
this session, of this client, at this host; RFC 7504 §3: a 521 greeting is "to indicate
that the host does not accept mail under any circumstances" - the host, not the domain. A
primary MX host that has the relay on a blocklist, or one taken out of service with a
521, and the message bounces though the backup MX host would take it. A 421 greeting goes
on to the next MX host already. Test:
`A_session_refused_by_the_first_MX_host_goes_to_the_next` - 554, 521; guard: 421.

Fixed: a greeting that is no 2yz refuses the session, not the message, and the next MX
host is tried; a permanent failure later in the session - of the sender, the recipients,
the content - still ends the delivery. When every MX host refused the session, the
message bounces; when one refused only for now, or could not be reached, it is tried
again later.

### O-22
**Closed** in [Vanaheimr/Hermod#301](https://github.com/Vanaheimr/Hermod/pull/301)
(`2e477d77`). **A refused session at one address of a multihomed next hop ended the attempt**
(`SMTPOutboundClient.cs:445`: `ConnectAsync` takes the first address that answers, and
what it says is the answer of the host). RFC 5321 §5.1: "The destination host (perhaps
taken from the preferred MX record) may be multihomed, in which case the domain name
resolver will return a list of alternative IP addresses. ... the SMTP sender MUST try
them in the order presented", and the list is tried "until a delivery attempt succeeds".
A next hop with two addresses, the first of which greets 421, has every message deferred
until that address is back - the next attempt asks it first again; one that greets 554
has it bounced. Seen on the way, without a test: the connect timeout (`:441`) is one for
all the addresses together, so an address that does not answer at all leaves no time for
the next. Test:
`A_session_refused_at_one_address_of_the_next_hop_goes_to_its_next_address` - 421, 554.

Fixed: the addresses of a host are tried one by one, in the order the resolver gave them,
each with a connect timeout of its own, and an address that refuses the session is
followed by the next. When every address that answered refused it, that is the host's
answer - for now only, if one refused only for now or could not be reached.

### O-23
**Closed** in [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304)
(`1583e599`). **A REQUIRETLS message went to an MX host that nothing vouched for**
(`SMTPOutboundClient.cs:177`: the MX records are taken as the resolver gives them, signed
or not; `:146`: REQUIRETLS asks for TLS, and that is all it asks for). RFC 8689 §2: "If
the SMTP server to which the message is being transmitted is identified through an MX
record lookup, its name MUST be validated via a DNSSEC signature on the recipient domain's
MX record, or the MX hostname MUST be validated by an MTA-STS policy"; §4.2.1: "If the
server lookup is accomplished via the recipient domain's MX record (the usual case) and is
not accompanied by a valid DNSSEC signature, the client MUST also validate the SMTP server
name using MTA-STS ... If there are no more MX hosts, the client MUST NOT transmit the
message to the domain". Whoever can answer the MX lookup names a host of theirs, with a
certificate valid for its own name, and the message goes there on TLS, REQUIRETLS and all -
the attack of §8.2 that REQUIRETLS is there to stop. Test:
`A_REQUIRETLS_message_goes_to_no_MX_host_that_neither_DNSSEC_nor_MTA_STS_vouches_for`;
guard: `A_REQUIRETLS_message_goes_to_an_MX_host_its_MTA_STS_policy_names`.

Fixed: a message that requires TLS goes only to the MX hosts the domain's MTA-STS policy
names - in enforce or testing mode - or to those of an MX record that validates, through
the DNSSEC validator of DANE (`EnableDane`). An MX record that does not validate holds the
message back for now (4.7.5); none that anything vouches for is "5.7.10", and nothing is
transmitted.

### O-24
**Closed** in [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304)
(`1583e599`). **An MX host without REQUIRETLS bounced the message** (`SMTPOutboundClient.cs:746`:
"550 5.7.30" is a permanent failure of the message; `:292`: a permanent failure that is no
refused session ends the delivery). RFC 8689 §4.2.1: "If any of the above steps fail, the
client MUST issue a QUIT to the server and repeat steps 2-5 with each host on the recipient
domain's list of MX hosts in an attempt to find a mail path that meets the sender's
requirements. ... If there are no more MX hosts, the client MUST NOT transmit the message to
the domain." A primary MX host that has not got REQUIRETLS yet, and the message bounces
though the backup MX host offers it. An MX host without STARTTLS, or one that refuses it, is
followed by the next one already. Test: `A_REQUIRETLS_message_goes_on_to_the_next_MX_host` -
an MX host that offers no REQUIRETLS; guards: one that offers no STARTTLS, one that refuses
it.

Fixed: 5.7.30, and 5.7.10 for a host without TLS the relay can authenticate (O-25), are
`SendResult.UnsuitableHost`: the next MX host is tried, as after a refused session (O-21).

### O-25
**Closed** in [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304)
(`1583e599`). **No TLS for a REQUIRETLS message was a failure for now** (`SMTPOutboundClient.cs:692`:
"454 STARTTLS required but not supported"; `:650`: "454 TLS certificate validation failed").
RFC 8689 §4.2.1: "If there are no more MX hosts, the client MUST NOT transmit the message to
the domain. Following such a failure, the SMTP client MUST send a non-delivery notification
to the reverse-path of the failed message ... Unable to establish TLS-protected SMTP
session: 5.7.10 Encryption needed". The message is tried again until the queue gives up on
it, days later, and the sender learns of it then, with a status that says "for now". Test:
`No_TLS_for_a_REQUIRETLS_message_is_a_non_delivery` - a next hop that offers no STARTTLS,
one whose certificate the relay does not trust.

Fixed: no STARTTLS, a STARTTLS refused for good, a certificate that cannot be
authenticated are "550 5.7.10" for a message that requires TLS; a STARTTLS refused for
now is a failure for now still. Secure TLSA records none of which is usable no longer
stand in for authentication.

### O-26
**Closed** in [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304)
(`1583e599`). **A bounce that carried REQUIRETLS was lost at a next hop without it**
(`SMTPOutboundClient.cs:746`: "5.7.30" whatever the reverse-path; `BounceHandler.cs:54`: a
message with a null reverse-path gets no bounce). RFC 8689 §4.2.1 holds "When sending a
message tagged as requiring TLS for which the MAIL FROM return-path is not empty (an empty
MAIL FROM return-path indicating a bounce message)"; §5: "When the MAIL FROM return-path is
empty, the REQUIRETLS parameter SHOULD NOT cause a bounce message to be discarded even if
the next-hop relay does not advertise REQUIRETLS". A bounce received with "MAIL FROM:<>
REQUIRETLS", for a sender whose MX host does not offer REQUIRETLS, is refused for good, and
nobody hears of it. Test: `A_bounce_with_REQUIRETLS_goes_to_a_next_hop_without_REQUIRETLS`.

Fixed: §4.2.1 holds for a message with a sender. A bounce with REQUIRETLS goes over
STARTTLS where offered, with REQUIRETLS where the next hop offers it, and on without
either.

### O-27
**Closed** in [Vanaheimr/Hermod#304](https://github.com/Vanaheimr/Hermod/pull/304)
(`1583e599`). **"TLS-Required: No" was not heeded** (no reference to the header field anywhere
in Hermod; `SMTPSession.cs:844`: a received message is tagged with the REQUIRETLS option
only; `SMTPOutboundClient.cs:146`: an MTA-STS policy in enforce mode holds for every
message). RFC 8689 §3: "No - The SMTP client SHOULD attempt to send the message regardless
of its ability to negotiate STARTTLS with the SMTP server, ignoring policy-based mechanisms
(including MTA-STS and DANE), if any, asserted by the recipient domain. Nevertheless, the
client SHOULD negotiate STARTTLS with the server if available"; §4.1: a server "MUST tag
that message with the option specified in the TLS-Required header field". The header field
is there "to report a misconfigured mail server, such as an expired TLS certificate" - the
very report the policy holds back. Test:
`A_message_with_TLS_Required_No_sets_the_MTA_STS_policy_aside` - an MX host that offers no
STARTTLS, one the policy does not name; guards:
`A_message_without_TLS_Required_keeps_to_the_MTA_STS_policy`, and
`With_REQUIRETLS_the_TLS_Required_field_is_ignored` (§4.1: "If the REQUIRETLS MAIL FROM
parameter is specified, the TLS-Required header field MUST be ignored").

Fixed: the one TLS-Required field of the header, "No", sets the recipient domain's MTA-STS
policy and DANE aside; STARTTLS is tried all the same. With REQUIRETLS the field is
ignored.

### O-28
**Closed** in [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) (`85b9194e`). **A next hop that refused the session for now was tried again at once for the next
message to it** (`QueueProcessor.cs:150`, `:228`: before an attempt only `CanSendToDomain`
is asked, and `:484` knows when the domain was last sent to and how often - not whether that
went well; `:345`: a failure for now sets the retry of the message, not of the destination).
RFC 5321 §4.5.4.1: "The sender MUST delay retrying a particular destination after one attempt
has failed"; "A client SHOULD keep a list of hosts it cannot reach and corresponding
connection timeouts, rather than just retrying queued mail items." A next hop that greets
with 421, or closes the connection unasked, is tried again for every message queued for it
in the meantime - each of them waiting for the same session to fail. `DomainCooldownSeconds`
(60 by default) is a rate limit: it holds back the next message after a delivery as after a
failure, and for a minute, not for the retry interval. Tests:
`A_destination_that_failed_is_not_tried_again_at_once` - a 421 greeting, a connection closed
at once; guards: `A_recipient_refused_for_now_does_not_hold_back_the_next_message` - a 450
to one RCPT is the recipient's failure, not the destination's -, and
`A_destination_that_took_a_message_takes_the_next_one_at_once`.

Fixed: the `QueueProcessor` keeps the destinations that failed at their last attempt - no
session, or none but a refusal of it, 421 or a connection closed, before any recipient was
answered - and holds back their messages until the message that failed there is due. Then
the first message that is due tries the destination, and the others wait for what it says;
one held back past its give-up time has failed and is bounced. A refusal of a recipient or
of the message is no failure of the destination.

### O-29
**Closed** in [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) (`85b9194e`). **The retry intervals and the give-up time could not be configured**
(`RetryCalculator.cs:34`: the intervals a private array; `:50`, `:51`: `MaxRetries` a
constant, `MaxQueueTime` a static field; `QueueProcessorConfig` has neither). RFC 5321
§4.5.4.1: "The parameters to the retry algorithm MUST be configurable." An operator whose
mail must give up sooner - or later -, or who retries a smart host of their own more often,
cannot. Tests: `The_give_up_time_is_configurable` - with no time left, a message refused for
now has failed and is bounced -, and `The_retry_intervals_are_configurable` - with three
hours, it is tried again in three hours; they look for `QueueProcessorConfig.GiveUpAfter` and
`QueueProcessorConfig.RetryIntervals` by name. Guard:
`By_default_a_message_refused_for_now_is_kept`.

Fixed: `QueueProcessorConfig` has `RetryIntervals`, `GiveUpAfter` and `MaxRetries`, with the
defaults `RetryCalculator` had - 30 minutes up to a day, five days, 12 attempts. The
Will-Retry-Until of a delay DSN is the give-up time the processor uses.

### O-30
**Closed** in [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) (`85b9194e`). **A message refused for now could be tried again after 27 minutes**
(`RetryCalculator.cs:37`: 30 minutes the first retry; `:60`: plus or minus 10 % "jitter").
RFC 5321 §4.5.4.1: "In general, the retry interval SHOULD be at least 30 minutes". The jitter
spreads the retries, as it should - but around 30 minutes, so that every other first retry
comes sooner, as soon as after 27. Test: `No_retry_comes_sooner_than_30_minutes` - 20 copies
of a message, each refused for now, the soonest of their retries.

Fixed: the jitter only adds, up to 10 %: no retry comes sooner than its interval.

### O-31
**Closed** in [Vanaheimr/Hermod#329](https://github.com/Vanaheimr/Hermod/pull/329) (`85b9194e`). **Recipients at one domain written two ways got a copy each**
(`SMTPSession.cs:1593`: the relayed recipients are grouped by their domain as written,
ordinally). RFC 5321 §4.5.4.1: when the server "to which a copy of the message is to be sent
is the same for multiple recipients, then only one copy of the message SHOULD be
transmitted. That is, the SMTP client SHOULD use the command sequence: MAIL, RCPT, RCPT, ...,
RCPT, DATA"; §2.4: "Mailbox domains follow normal DNS rules and are hence not case
sensitive"; RFC 5890 §2.3.2.1: a U-label and its A-label are the same label. RCPT TO:
first@outbound.test and second@OUTBOUND.test are queued as two messages for two "domains",
and go in two transactions to the same MX host; first@bücher.test and
second@xn--bcher-kva.test alike. `MailSender` groups without regard to case, but not the two
forms of a name either. Tests: `Recipients_at_one_domain_get_one_copy` - other capitals,
U-labels and A-labels; guards: the same domain written alike, and
`Recipients_at_two_domains_get_two_copies`.

Fixed: the server and `MailSender` group the recipients by `Idna.Key` - A-labels, lower
case, no trailing dot - and the queued message targets that name.

### O-32
**Closed** in [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) (`cd22515f`). **The relay sent binary data to a next hop without BINARYMIME**
(`SMTPOutboundClient.cs:830`, `:837`: only octets above 127 are looked for - not the length
of a line, not a NUL; `:913`, `:922`: every message goes as DATA). RFC 3030 §3: to a server
that does not offer BINARYMIME "the sender-SMTP MUST NOT, under any circumstances, send binary
data" - it converts the message, or "may treat this as a permanent error"; RFC 2045 §2.7 and §2.8: 7bit and 8bit data are "relatively short lines with 998 octets or
less between CRLF line separation sequences", and no NULs; §2.9: binary data is "data where
any sequence of octets whatsoever is allowed".
A message with Content-Transfer-Encoding: binary that an application gave `MailSender` - a
line of 1200 octets, a NUL - goes on as DATA, without any BODY= even, since none of its octets
is above 127. The server takes a message sent as BDAT as its octets (`SMTPSession.cs:1215`),
so binary data a client sent it goes on the same way. Tests:
`Binary_data_is_not_relayed_to_a_next_hop_without_BINARYMIME` - 8BITMIME alone, CHUNKING
without BINARYMIME, each with a line of 1200 octets and with a NUL; guard:
`A_line_of_998_octets_is_relayed`.

Fixed: to a next hop that does not offer BINARYMIME and CHUNKING, binary data is a permanent
failure, 5.6.3, and bounced - "it may treat this as a permanent error"; no conversion.

### O-33
**Closed** in [Vanaheimr/Hermod#331](https://github.com/Vanaheimr/Hermod/pull/331) (`cd22515f`). **The relay sent binary data as DATA to a next hop that offers BINARYMIME**
(`SMTPOutboundClient.cs:913`: the relay knows no BDAT; `:852`: BODY=8BITMIME is the one body
type it gives). RFC 3030 §3: "BINARYMIME cannot be used with the DATA command", and binary
data is BODY=BINARYMIME; RFC 6152 §3: 8BITMIME "DOES NOT provide a means of transferring an
object with the BINARY content-transfer-encoding". A next hop that offers CHUNKING and
BINARYMIME is sent a line of 1200 octets as DATA, declared nothing. Test:
`Binary_data_goes_to_a_next_hop_with_BINARYMIME_as_BODY_BINARYMIME_only` - as BDAT with
BODY=BINARYMIME, or not at all.

Fixed: binary data goes to a next hop that offers BINARYMIME and CHUNKING as BDAT LAST, with
BODY=BINARYMIME, its octets as they are (`MessageOctets.Bdat`); everything else as DATA, as
before.

The thirty-ninth round's tests (`OutboundClientTests.AddressLiterals.cs`) deliver to a
recipient at an address literal of the scripted next hop - 127.0.0.1, or ::1 where there is an
IPv6 loopback; the IPv6 cases are inconclusive where a container has none -, as the MX port
the relay connects to. Covered without a finding: an address literal, IPv4 or IPv6, is
delivered to without an MX lookup; an IPv4 literal is no reason for an MTA-STS or a TLSA lookup;
a literal that is no address at all - `[300.1.1.1]`, `[foo:bar]` - fails at once (5.4.4); and a
certificate for a DNS name only is not taken for the host of an address literal.

### O-34
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **What is no address literal was delivered to, as the platform reads an address**
(`PublicAddresses.cs:116` to `:127`: `IPAddress.TryParse` of what is between the brackets,
after an "IPv6:" if there is one). RFC 5321 §4.1.3: `IPv4-address-literal = Snum 3("."
Snum)`, "Snum = 1*3DIGIT ; representing a decimal integer value in the range 0 through 255",
`IPv6-address-literal = "IPv6:" IPv6-addr`. The platform reads more than the grammar has:
you@[127.1], two Snum, went to 127.0.0.1, as did you@[2130706433], one number, and
you@[0x7f.0.0.1], a Snum in hexadecimal; you@[IPv6:127.0.0.1] went over IPv4, and you@[::1],
an IPv6 address without "IPv6:", to ::1. None of them names a host - RFC 3463 X.1.3: "The
destination address was syntactically invalid" -, and a rule of the operator's about
[127.0.0.1] does not see [127.1]. Test: `No_address_literal_is_delivered_to`, five cases;
guard: `An_address_literal_is_delivered_to` - `[127.0.0.1]`, `[IPv6:::1]`,
`[IPv6:0:0:0:0:0:0:0:1]`.

Fixed: `PublicAddresses.TryParseLiteral` reads anything in brackets with `AddressLiteral`, the
grammar of S-59; a bare address, as a smart host is configured, is read as before. What is in
brackets and no address literal fails at once with `553 5.1.3`.

### O-35
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **The host of an address literal was sent the literal as its name in SNI**
(`SMTPOutboundClient.cs:782`: the TLS target host is the MX host, which for an address literal
is the literal, brackets and all). RFC 6066 §3: ""HostName" contains the fully qualified DNS
hostname of the server, as understood by the client"; "Literal IPv4 and IPv6 addresses are not
permitted in "HostName"." The next hop of you@[127.0.0.1] was sent "[127.0.0.1]", that of
you@[IPv6:::1] "[ipv6:::1]" - no host name, and no address either: a server that answers a name
it does not know with an alert, or with the certificate of another name, is given one. Test:
`No_SNI_is_sent_to_the_host_of_an_address_literal`, IPv4 and IPv6.

Fixed: the TLS target host of an address literal is its address, not its text; the platform
sends no SNI for an address - on Windows (SChannel) and on Linux (OpenSSL).

### O-36
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **The certificate of the host of an address literal was checked against the text of
the literal** (`SMTPOutboundClient.cs:782`, `:1513`). RFC 9525 §6.2: "If the reference
identifier produces an IP address, the client MUST match the IP address"; "An IP-ID reference
identifier MUST exactly match the value of an iPAddress entry in subjectAltName". The platform
is told to check the certificate for "[127.0.0.1]", which no certificate names: a certificate
for 127.0.0.1 and ::1 - iPAddress entries, and nothing else - is
`RemoteCertificateNameMismatch`, and a client that wants a valid certificate
(`RequireValidCertificate`, `RequireStartTls`) delivers to no address literal at all, the
message queued until it bounces. Test:
`A_certificate_for_the_address_of_an_address_literal_is_valid_for_its_host`, IPv4 and IPv6,
under a validator of the operator's that sets the chain aside and leaves the name to the
platform; guard: `A_certificate_for_a_name_only_is_not_valid_for_the_host_of_an_address_literal`.

Fixed: with the address as the target host (O-35), the platform matches it against the
iPAddress entries of the certificate.

### O-37
**Closed** in [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) (`23079ce1`). **A queued message the queue stored here kept the Return-Path it came with**
(`LocalDelivery.cs:53`: the Return-Path of the envelope goes in front of the message as it is).
RFC 5321 §4.4: "When the delivery SMTP server makes the "final delivery" of a message, it
inserts a return-path line at the beginning of the mail data"; "exactly one return path SHOULD
be present when the message is delivered"; "SMTP servers making final delivery MAY remove
Return-path header fields before adding their own". The server does so with a message that
arrives over SMTP (`SMTPSession.cs:1658`, `WithoutReturnPath`); the queue's local delivery,
new in `a552e3ca`, does not. A message an application queues for a local recipient with a
Return-Path of its own - one it was stored with and is now passed on - is stored with two:
`Return-Path: <app@client.example>`, then `Return-Path: <someone@elsewhere.example>`. Test
(`OutboundClientTests.LocalDelivery`): `A_message_the_queue_stores_here_has_one_Return_Path`;
guard: `A_message_the_queue_stores_here_begins_with_its_Return_Path`.

Fixed: the local delivery removes the Return-Path fields of the message before it puts the
envelope's in front, as the server does with a message that arrives over SMTP
(`SMTPSession.WithoutReturnPath`).

### O-38
**Closed** in [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) (`23079ce1`). **A delivery that failed with an error was never given up on**
(`QueueProcessor.cs:333` to `:348`: what an attempt throws defers the message, and nothing else;
the give-up time is looked at only for a reply of 4yz, `:389`). RFC 5321 §4.5.4.1: "Retries
continue until the message is transmitted or the sender gives up"; "The parameters to the retry
algorithm MUST be configurable"; §6.1: "If there is a delivery failure after acceptance of a
message, the receiver-SMTP MUST formulate and mail a notification message". Since the queue
stores a message for a local domain itself (`LocalDelivery`), a mail store that cannot take it
- a disk that is full - throws into that path. With no give-up time left (`GiveUpAfter` zero),
a message the store refuses is deferred, as at the first attempt, and its sender gets no bounce;
it is kept and tried for as long as the store refuses, past any give-up time. Test:
`A_message_the_mail_store_cannot_take_is_given_up_on_at_the_give_up_time`; guard:
`By_default_a_message_the_mail_store_cannot_take_is_kept`.

Fixed: an attempt that failed with an error is given up on as one a 4yz reply refused - past
the give-up time or after its retries, failed, and bounced; not when the queue is being stopped,
which cut the attempt short.

### O-39
**Closed** in [Vanaheimr/Hermod#448](https://github.com/Vanaheimr/Hermod/pull/448) (`c0345810`). **The relay put an envelope address with control characters into MAIL and RCPT as it
was** (`DsnCommands.cs:186`, `:192`, `SMTPOutboundClient.cs:1035`: "MAIL FROM:<" and "RCPT TO:<"
with the address between them, as `SMTPOutboundClient.cs:992` and `:1036` use them). RFC 5321
§4.1.2: "These characters MUST NOT be used in MAIL or RCPT commands or other commands that
require mailbox names", of ASCII "control characters" (decimal value 0-31 and 127); §2.3.8: "SMTP
client implementations MUST NOT transmit these characters except when they are intended as line
terminators". An envelope given to `MailSender.SendDirectAsync` with a recipient `you` CR LF
`RCPT TO:<postmaster>` CR LF `NOOP <x@outbound.test` is relayed as `RCPT TO:<you`,
`RCPT TO:<postmaster>` and `NOOP <x@outbound.test>`, and a reverse-path with CR LF and a command
in it the same way: the next hop is named a recipient the application never named. A bare LF
ends the command early as well, an HT goes into the RCPT as it is. The server does not take such
a path since S-68 and S-69; an application that hands the relay its envelope directly still
can. Test (`OutboundClientTests.Envelope`): `No_control_character_goes_into_a_relayed_MAIL_or_RCPT`
- CR LF in the local part, in the reverse-path, a bare LF, an HT; guard:
`A_relayed_envelope_without_control_characters_is_sent`.

Fixed: `SMTPOutboundClient.SendAsync` takes an envelope with a control character in an address to
no host - a permanent failure, 553 with 5.1.7 for the reverse-path and 5.1.3 for a recipient (RFC
3463 X.1.7, X.1.3) -, which covers `MailSender.SendDirectAsync` and the queue; `MailSender.SendAsync`
does not queue such a message at all and throws an `ArgumentException`, as it does for a bad ENVID.

### O-40
**Closed** in [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) (`26e50044`).
**The relay did not see an internationalized message whose UTF-8 is in the header fields
of its body parts** (`SMTPOutboundClient.cs:976`, `:1484`: the envelope and the header section, up to
the first CRLF CRLF). As C-32, with the rules there; and here the client has said what the message
is: RFC 6531 §3.6, "The MAIL command parameter SMTPUTF8 asserts that a message is an
internationalized message or the message being sent needs the SMTPUTF8 support". A message that came
with `MAIL FROM:<app@client.example> BODY=8BITMIME SMTPUTF8` and an attachment named `Übung.txt` is
relayed with `MAIL FROM:<app@client.example> BODY=8BITMIME`, to a next hop with SMTPUTF8 and to one
without: the queue does not keep the parameter, and the relay looks for itself, at the header
section only. Test: `UTF_8_in_the_header_of_a_part_is_relayed_with_SMTPUTF8_only`, four cases as for
C-32. Guard: `UTF_8_in_the_text_of_a_part_is_relayed_without_SMTPUTF8`, two cases.

What a fix has to weigh: programs that know nothing of SMTPUTF8 write such file names too, and
their messages come without the parameter. A relay that takes every one of them for an
internationalized message returns to its sender what a next hop without SMTPUTF8 has taken so far.

Fixed: the queue keeps whether MAIL had SMTPUTF8 (`QueuedMail.SmtpUtf8`). A message that came with
it and has UTF-8 in the header of a part goes to a next hop that offers SMTPUTF8, with the
parameter, or fails for good with 5.6.7. One that came without it goes with the parameter where the
next hop offers it, and to any other as it came. `MailSender` sends what its own application wrote,
and is held to the rule as the submission client is.

### O-41
**Closed** in [Vanaheimr/Hermod#548](https://github.com/Vanaheimr/Hermod/pull/548) (`ac36766a`).
**A recipient refused for now is forgotten when the relay ends right after the attempt**
(`QueueProcessor.cs:508`, `:528`: the message is noted as delivered, or as failed, and only then are
the recipients refused for now queued again, as a message of their own). RFC 5321 §6.1: a server that
accepts a message "MUST NOT lose the message for frivolous reasons, such as because the host later
crashes". Of a message to `here@` and `later@`, the next hop takes the first and answers the second
with 450. The queue moves the message to `queue/delivered`, without its content; a host that crashes
now has nothing left for `later@`: no message to try again, no report, and the message's own entry
says "Delivered".

It takes no crash: `QueueProcessor.StopAsync` (`:138`) cancels the token all of these writes are given,
and does not wait for the deliveries under way (`:201`, `:277`). Stopped there, the relay does not
write what is left. Test: `A_recipient_refused_for_now_survives_the_end_of_the_relay`, three cases - a
crash after one recipient was accepted, or refused for good, and the other refused for now; the relay
stopped in the first of these. A crash is a copy of the queue's directory after a write, opened as a
new `FileMailQueue`; after every write of the attempt, each recipient something is owed for has to
have the message waiting, or a report on it. Guards: all recipients refused for now, and a mail store
that failed - the message stays one entry.

Fixed: the message for the recipients refused for now is queued first, and the attempt is noted
last. `StopAsync` waits for the deliveries under way, and what follows an attempt is written whether
the relay is stopping or not. An attempt the stop itself cut short does not count: the message is
due again when the relay starts.

### O-42
**Closed** in [Vanaheimr/Hermod#551](https://github.com/Vanaheimr/Hermod/pull/551) (`4f7e6007`).
**A recipient refused for now beside another is tried again at once**
(`QueueProcessor.cs:584` and `:587`: the recipients refused for now are queued as a message of their
own, with a `NextRetry` in half an hour - but as a new message, `FileMailQueue.cs:234`, and
`ConsumeNewMailsAsync`, `:192` to `:214`, tries a new message without a look at its `NextRetry`). RFC
5321 §4.5.4.1: "The sender MUST delay retrying a particular destination after one attempt has failed.
In general, the retry interval SHOULD be at least 30 minutes". Of a message to `here@` and `later@`, the
next hop takes the first and answers the second with 450. With no cooldown per domain, `later@` is
tried again in the same second. By default the cooldown is a minute: the message is deferred by it
(`:200`), and the half hour, or whatever `RetryIntervals` says, is overwritten with that minute. A
next hop that greylists gets the retry before the time it asks for, and the one after that waits an
hour, the second interval: the first is never used. Test:
`A_recipient_refused_for_now_beside_another_waits_for_its_retry`, five cases - the other recipient
accepted, or refused for good; the default configuration; a greylisted recipient; an interval of three
hours.

Guards: both recipients refused for now - the message stays one entry, and waits -, and
`Recipients_over_the_limit_of_the_next_hop_go_in_the_next_transactions`: 250 recipients, of whom the
next hop takes 100 in a transaction and answers the others with `452 4.5.3`. RFC 5321 §4.5.3.1.8 has a
client "be prepared to transmit in 100-recipient "chunks"", and RFC 3463 §3.6 has it that X.5.3 "should
normally result in the segmentation of the message into two". That reply says nothing of the recipient,
and a fix that lets the third chunk wait an hour and a half would be none.

Fixed: a new message that is deferred and not due is left to the retry check. Recipients over the
limit - 4yz with X.5.3, 452 or 552 without an enhanced status code - go in the next transaction as
before, after one that took somebody, and it does not count as a retry. The id of such a copy, its file
name in the queue, no longer grows with every transaction: after 20 of them the file could not be
written, and the recipients that were left were bounced.

### O-43
**Closed** in [Vanaheimr/Hermod#551](https://github.com/Vanaheimr/Hermod/pull/551) (`4f7e6007`).
**The operator's limits do not hold for a recipient refused for now beside another**
(`QueueProcessor.cs:577` to `:587`: queued again without asking `ShouldGiveUp`, as `:503` and `:427`
do). RFC 5321 §4.5.4.1: "Retries continue until the message is transmitted or the sender gives up";
"The parameters to the retry algorithm MUST be configurable." With `MaxRetries` 1, or with
`GiveUpAfter` over, `later@` is tried once more, and only then bounced. That comes at once today, for
O-42; when the retry waits for its interval, it is about a day after the time the sender was told in the
Will-Retry-Until of a "delayed" DSN. Test:
`A_recipient_refused_for_now_for_the_last_time_is_bounced`, three cases - one attempt allowed, the other
recipient accepted or refused for good; the give-up time over. Guards: the same limits for a message
with no other recipient.

Fixed: `ShouldGiveUp` is asked before the recipient is queued again; given up on, it is bounced.

### O-44
**Closed** in [Vanaheimr/Hermod#552](https://github.com/Vanaheimr/Hermod/pull/552) (`681fdc33`).
**The timer for a reply begins again with every piece of it**
(`SMTPConnection.cs:185`: `CancelAfter` for each read, in the loop that collects a line, and
`ReadReplyAsync` calls that for each line): what C-33 is in the submission client. RFC 5321 §4.5.3.2: "It
MUST use per-command timeouts"; "a timer is set for each SMTP command". A next hop may send 1000 lines of
64 KiB before the relay gives up, and with the default `ReadTimeoutMs` of 5 minutes, or the 10 minutes of
the end of the data, it can hold a delivery open for as long as it likes. Test:
`The_timer_of_the_relay_is_for_the_command`, five cases, as for C-33; the relay counts the message
delivered. Guard: `The_relay_reads_a_reply_that_comes_in_pieces_in_time`, three cases.

Fixed: one deadline for the whole reply, as in C-33.

### O-45
**Closed** in [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) (`8304b7f7`).
**A next hop that does not go on with the TLS handshake is waited for without end**
(`SMTPOutboundClient.cs:865`: `AuthenticateAsClientAsync` runs on the stream beneath `SMTPConnection`,
which has the timers, and has the token of the queue's stop only). RFC 5321 §4.5.3.2: "An SMTP client MUST
provide a timeout mechanism. It MUST use per-command timeouts rather than somehow trying to time the
entire mail transaction." A server that answers STARTTLS with 220 and says nothing more, or an octet now
and then, holds the delivery until the relay is stopped; the message is neither tried again nor bounced.
By the code, each such delivery keeps its place in the queue as well: ten of them, the default of
`MaxConcurrentDeliveries`, and nothing goes out any more. The submission client has a timer for the
handshake (`TLSHandshakeTimeout`). Test: `The_relay_does_not_wait_without_end_for_a_TLS_handshake`, two
cases - with a timer of 2 seconds, the relay still waits after 12. Guard:
`A_slow_TLS_handshake_in_time_is_waited_for`.

Fixed: the handshake has the timer of a reply, `ReadTimeoutMs`.

### O-46
**Closed** in [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) (`8304b7f7`).
**A message with "TLS-Required: No" does not go out when the TLS handshake fails**
(`SMTPOutboundClient.cs:891`: a failed handshake is a failure for now, whatever the message needs; a
connection closed in the handshake is not caught there at all, and ends the same way). RFC 8689 §4.2.2:
"When sending such a message, the sending (client) MTA MUST: ... Attempt to negotiate STARTTLS if possible,
and follow any policy published by the recipient domain, but do not fail if this is unsuccessful." The
header field is there "to report a misconfigured mail server" (§3), and the report on a server whose TLS
is broken does not reach it. After O-27, a policy that asks for TLS and a server that offers none do not
stop such a message; a server that offers TLS and cannot do it does. Test:
`A_message_with_TLS_Required_No_goes_out_although_the_TLS_handshake_fails`, three cases - a fatal alert, an
answer that is no TLS, a connection closed. Guard:
`A_message_that_needs_TLS_does_not_go_without_it_after_a_failed_handshake`, six cases - an MTA-STS policy in
enforce mode, `RequireStartTls`, REQUIRETLS.

Fixed: when a handshake fails and the message needs no TLS, the relay connects to the same address again
and sends without STARTTLS.

### O-47
**Closed** in [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) (`8304b7f7`).
**A next hop whose TLS handshake fails never gets a message, though nothing asks for TLS**
(`SMTPOutboundClient.cs:891`, as O-46). No MUST is broken: RFC 3207 leaves it to the client. The relay
documents its default as opportunistic TLS after RFC 7435, whose §4 has of SMTP: "As a work-around, it is
common for a client MTA to fall back to cleartext when the TLS handshake fails, or when TLS fails during
message transmission. This is a reasonable trade-off, since STARTTLS only protects against passive
attacks." The relay itself goes on in cleartext when STARTTLS is not offered, and when it is refused with
454; only after a 220 does the message wait, at every try, until it is bounced. It gains nothing by it:
who can break the handshake can take STARTTLS out of the reply to EHLO as well. The same under an MTA-STS
policy in testing mode, where RFC 8461 §5 has "in any case, messages may be delivered as though there were
no MTA-STS validation failure". Not meant: a certificate that is not valid, with which the session goes on
inside TLS - RFC 7435 §4 has a fall back to cleartext for that as "NOT consistent with OS principles". Test:
`Opportunistic_TLS_that_fails_does_not_keep_the_message`, three cases. Guard:
`A_refused_STARTTLS_does_not_keep_the_message`.

Fixed: as O-46. A message still does not go in cleartext when MTA-STS in enforce mode, DANE, REQUIRETLS or
`RequireStartTls` ask for TLS, when the relay has credentials to send to a smart host, and when it was the
relay that turned the certificate down.

### O-48
**Closed** in [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) (`2432052c`).
**A message whose attempt ends while the disk is full is never tried again**
(`QueueProcessor.cs:454`: what became of the attempt is written once more after it could not be, and when
that fails as well, `:345` logs it). RFC 5321 §6.1: "It MUST NOT lose the message for frivolous reasons,
such as because the host later crashes or because of a predictable resource shortage"; §4.5.4.1: "mail that
cannot be transmitted immediately MUST be queued and periodically retried by the sender". On the disk the
message stays as being delivered (`Processing`), and the retry check takes what is pending or deferred only.
When the disk has room again, everything else goes on; this message waits until the relay is started anew,
and its sender hears nothing. The mail store on the same disk makes that likely: it cannot take the
message, and that cannot be noted. Test: `A_message_is_tried_again_when_the_disk_has_room_again`, two
cases, and `A_bounce_goes_out_when_the_disk_has_room_again`. Guard:
`A_message_is_tried_again_after_a_write_that_failed`, two cases.

Fixed: what could not be written is kept in memory - the reports, the copies, the state, each until it is
done - and written at the next retry check, or when the relay is stopped. An attempt that cannot be noted
before it starts is not made. A queue opened on a full disk still tries the message it was interrupted at.

### O-49
**Closed** in [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) (`2432052c`).
**One failure of the queue at a retry check ends the retries of every message**
(`QueueProcessor.cs:249`: the loop over the retry checks ends with any exception but the stop's - from the
look for what is due, `:270`, or from noting that a message is held back, `:827`). RFC 5321 §4.5.4.1: "mail
that cannot be transmitted immediately MUST be queued and periodically retried by the sender"; "Retries
continue until the message is transmitted or the sender gives up". Nothing is logged, `IsRunning` stays
true, and new mail goes out as before; what was deferred is not tried again until the relay is started
anew. The loop over the new mail ends in the same way (`:185`, from `:211` and `:827`): new messages then go
with the next retry check, up to a minute later - no requirement of the RFC, but the end of what the class
is for. By the code, `StopAsync` throws that exception as well, and does not wait for the deliveries under
way. Test: `The_relay_goes_on_trying_after_a_failure_of_its_queue`, two cases, and
`A_new_message_goes_at_once_after_a_failure_of_the_queue`. Guard:
`Messages_that_waited_for_the_next_hop_go_when_it_is_back`.

Fixed: both loops log a failure of the queue and go on.

### O-50
**Closed** in [Vanaheimr/Hermod#579](https://github.com/Vanaheimr/Hermod/pull/579) (`2432052c`).
**A message that has arrived is sent again when the relay could not note that**
(`QueueProcessor.cs:401`: the exception from writing `Delivered`, `:505`, is taken for one of the attempt,
and the message deferred). RFC 5321 §4.5.4.1: "Retries continue until the message is transmitted or the
sender gives up" - it was transmitted, and the relay knows. One write that fails, as on Windows by S-97,
and the recipients get the message a second time after the retry interval. A crash at this moment may do
that too: there nobody knows (§6.1), here only the note is missing. Test:
`A_message_that_arrived_is_not_sent_again`, two cases. Guard: `A_message_noted_as_delivered_is_sent_once`.

Fixed: a failure to write is not taken for one of the attempt. As O-48: `Delivered` is written later, and
the message is not sent again.

### O-51
**Closed** in [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) (`22a63976`).
**The relay's DKIM signature has the domain and the selector as they are configured**
(`DNSVerifications/DkimSigner.cs:196`, `:197`: `d=` and `s=`). RFC 6376 §3.5, of d=: "Internationalized
domain names MUST be encoded as A-labels", and of s=: "Internationalized selector names MUST be encoded as
A-labels"; RFC 8616 §5: "This rule is relaxed only for internationalized message header fields". The
signature is put on before the relay asks whether the message needs SMTPUTF8 (`SMTPOutboundClient.cs:143`,
`:1136`): a message in ASCII, for a sender and a recipient in ASCII, is an internationalized one then, and a
next hop that does not offer SMTPUTF8 does not get it - "553 5.6.7 ... does not offer SMTPUTF8, which the
message needs", a permanent failure of every message signed with that key. Where the next hop offers it, a
verifier that knows RFC 6376 only finds no key. Tests:
`A_signature_names_its_domain_and_its_selector_in_A_labels`, two cases,
`A_signed_message_reaches_a_server_without_SMTPUTF8`, one case. Guards: the other case of each - domain and
selector configured in A-labels -, and `The_signature_of_an_internationalized_message_holds`, where RFC 8616
§5 has U-labels as a SHOULD and A-labels "remain valid".

Fixed: `DkimSigner` writes `d=` and `s=` in A-labels, in an internationalized message as well: RFC 8616 §5 has
U-labels there as a SHOULD, but a verifier that knows RFC 6376 only finds no key by them. Whether a message has
a signature of its domain already is asked without regard to the form of either name.

### O-52
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The outcomes of RCPT are kept only when the message was taken** (`SMTPOutboundClient.cs:1325`), and
not at all when DATA is refused. RFC 5321 §4.2.1 says of 5yz: "The SMTP client SHOULD NOT repeat the exact
request (in the same sequence)". A recipient told 550 is tried for days, when the next hop answers 451 to the
message for the others, and its sender hears of it when the queue gives up; one told 450 is reported as failed,
with the 554 of a message it was no recipient of, and never tried again; and of two that fail for two reasons
both have the last one in the report, where the Status is to be "the delivery status of the message to that
recipient" (RFC 3464 §2.3.4). Tests: `A_recipient_refused_for_good_is_not_tried_again_with_the_others`,
`Two_recipients_that_fail_differently_are_reported_with_their_own_status`,
`A_recipient_refused_for_now_is_tried_again_when_the_others_fail`. Guard: `Recipients_are_reported_as_before`,
two cases.

Fixed: the reply to DATA, or to the message, goes with those to RCPT (`SendResult.After`). Who was refused before
keeps that answer, and the others have that of the message.

### O-53
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**A look at the queue takes the 50 that are due for longest** (`QueueProcessor.cs:273`), and leaves
each where it is when its domain has to wait. By default that is every one but one a minute. RFC 5321 §4.5.4.1:
"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender". With more
than 50 messages due for one domain - a newsletter to one that greylists - nothing else is retried until they
are gone, one a minute. Test: `A_backlog_for_one_destination_does_not_keep_another_from_its_retry`, one of its
three cases.

Fixed: a message whose domain has to wait is passed over, and the 50 are those that are sent.

### O-54
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**What is no host name has no address** (`DNS/Client/NameResolution.cs:156`,
`SMTPOutboundClient.cs:1611`): 550 5.4.4, "No MX host of ... has an address", and nobody asked the DNS. RFC 5321
§5.1 has the client try "each of the relevant addresses in this list"; RFC 2181 §11: "Implementations of the DNS
protocols must not place any restrictions on the labels that can be used". An application may (the same
section), and to take such a name is no requirement; but what the sender is told is not so, and the host would
take the message. Tests: `The_address_of_an_MX_host_is_asked_for`,
`An_MX_host_with_an_underscore_that_could_not_be_looked_up_does_not_bounce_the_message`.

Fixed: the name an MX record has is looked up as the DNS has it, host name or not.

### O-55
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**Which messages were reported is kept in memory** (`QueueProcessor.cs:52`), by their ids: a start
forgets it, and so does the copy for the recipients that are left, which has an id of its own. RFC 3461 §5.2.5
lets an MTA issue a "delayed" DSN when it could not deliver "for an extended length of time"; that it is one
only is no requirement, but the relay keeps to it as long as it runs. Test: `A_delay_is_reported_once`, one of
its two cases.

Fixed: the time of the report is kept with the message, `QueuedMail.DelayReportedAt`, and goes with the copy for
the recipients that are left.

### O-56
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**A refused EHLO is the answer to the message** (`SMTPOutboundClient.cs:904`, `:1104`), where a
refused greeting is that of the host alone since [O-21](#o-21). RFC 5321 §5.1: "the SMTP client MUST be able to
try (and retry) each of the relevant addresses in this list in order, until a delivery attempt succeeds". A
server refuses a client by its name, or by a list, at EHLO as well as before it, and knows of no message then.
Test: `EHLO_refused_by_the_first_MX_host_goes_to_the_next`, two of its three cases.

Fixed: a refused EHLO, or HELO after it, is the refusal of that host, as its greeting is. The next one is tried.

### O-57
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**With the connection the replies to RCPT are lost** (`SMTPOutboundClient.cs:1334`): the exception
knows nothing of them. What [O-52](#o-52) is for a message that is refused, this is for one that is not
answered. A SHOULD - RFC 5321 §4.2.1 of 5yz: "The SMTP client SHOULD NOT repeat the exact request (in the same
sequence)". A next hop that breaks down over a message does so each time, and the sender hears of the wrong
address when the queue gives up. Test: `The_reply_to_RCPT_outlives_the_connection`, one of its three cases.

Fixed: the exception has the replies with it. When no other MX host takes the message, the recipient that was
refused is reported, and the others are tried again.

### O-58
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The same as [S-111](#s-111) and [C-38](#c-38)**, in a place of its own
(`SMTPOutboundClient.cs:1397`). Test: `A_client_ends_tls_with_an_alert`, the case of the relay.

Fixed with [S-111](#s-111).

### O-59
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**MAIL goes without SIZE=** (`SMTPOutboundClient.cs:1255`), also when the next hop offers it; the
submission client has it. A SHOULD - RFC 5321 §4.5.3.1.7: "SMTP client systems that will send large messages
SHOULD utilize it when possible". A next hop that has no room for 40 MB, or not now, says so after the last
octet. Test: `A_relayed_message_is_declared_with_its_size`. Guard:
`No_size_is_declared_to_a_next_hop_without_SIZE`.

Fixed: MAIL has SIZE= when the next hop offers it: the octets of the message with the CR LF of each line, without
dot-stuffing (RFC 1870 §5).

### O-60
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The line is compared with "TLS-Required:"** (`SMTPOutboundClient.cs:1545`). RFC 5322 §4.5: "any
amount of white space is allowed before the ":" at the end of the field name", and §4: such forms "MUST be
accepted and parsed by a conformant receiver". The policy of the next hop is enforced on a message whose sender
asked for the opposite. Test: `TLS_Required_No_is_read_as_RFC_5322_has_a_field`, two of its three cases.

Fixed: white space before the colon is taken off the name of the field.

### O-63
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**What [C-44](#c-44) is for the client**: PLAIN when it is offered, LOGIN when it is not
(`SMTPOutboundClient.cs:1432`). The 534 to PLAIN is permanent, and so every message through this smart host
bounces. Test: `A_mechanism_the_smart_host_refuses_is_followed_by_another`, one of its two cases.

Fixed: after 432, 504 and 534 to PLAIN, LOGIN is tried when it is offered.

### O-61
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**What is no 5yz is tried again** (`SMTPOutboundClient.cs:1825`). A SHOULD - RFC 5321 §4.2: "Clients
that receive such out-of-range codes SHOULD normally treat them as fatal errors and terminate the mail
transaction". The sender hears of it when the queue gives up. Test:
`A_reply_code_out_of_range_is_a_fatal_error`, three of its five cases.

Fixed: a code with another first digit than 2 to 5 is a `PermFail`. A line that has no code is tried again, as
before.

### O-62
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The same as [C-43](#c-43)**, for a message given to `MailSender` (`MailSender.cs:82`). Test:
`A_message_to_blind_copies_alone_goes_with_an_empty_Bcc_field`, the case of the queue.

Fixed with [C-43](#c-43): both make the message with `MailSender.MessageOf`.

### O-64
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The same as [C-45](#c-45)** (`SMTPOutboundClient.cs:1464`). Test:
`The_user_name_for_the_smart_host_is_prepared`, two of its four cases.

Fixed as [C-45](#c-45) is.

### O-65
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The processor asks for all that is due, and the queue gives it with its content**
(`QueueProcessor.cs:284`, `FileMailQueue.cs:255`), though it takes only some of it at a time. 300 messages of 1
MB held 595 MB, and one look took 4.3 seconds. No RFC says how a queue is read; but it is long when a
destination was away, and RFC 5321 §4.5.4.1 says of such mail that it "MUST be queued and periodically retried
by the sender" - a process that runs out of memory does not. Test:
`A_look_at_the_queue_does_not_hold_every_message_in_memory`, the case of 150 messages.

Fixed: `IMailQueue.GetDueAsync` names what is due without its content, and a message is read when it is taken. A
queue of one's own has a default for it. `FileMailQueue` still reads every message that is due once, when it
starts.

### O-66
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**What is wrong with the credentials of the relay counts as a refusal of the message**
(`SMTPOutboundClient.cs:1425`, `:1475`, `:1481`). RFC 5321 §6.1: a server that took a message "MUST NOT lose the
message for frivolous reasons"; RFC 4954 §6, of 535: "In this case, the client SHOULD ask the user to supply new
credentials" - that is the operator here. No RFC says what a relay does; this one returns all it has because a
password was changed, where 454 makes it wait. Test: `The_credentials_of_the_relay_are_no_fault_of_the_message`,
four of its cases; the one with 454 is a guard. Guard: `A_refusal_of_the_message_by_the_smart_host_is_one`.

Fixed: whatever keeps the relay from signing in is a `TempFail`, and an error in the log. The sender hears of it
from a report of the delay, or when the message expires. Two cases of D-24 and D-25 took it for final, and wait for
the report of the delay now.

### O-67
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Messages that are held back count as tried** (`QueueProcessor.cs:268`, `:362`): a look at the queue
takes 50, and when 50 wait for a destination that failed, no other is reached. RFC 5321 §4.5.4.1: "mail that
cannot be transmitted immediately MUST be queued and periodically retried by the sender". [O-53](#o-53) is the
same for the limits per domain. Test: `A_backlog_for_a_dead_destination_does_not_keep_another_from_its_retry`;
its other case is the guard.

Fixed: one of them that is put off does not count, and the look goes on to the next.

### O-68
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`GetStatisticsAsync` works with what the queue lists as pending** (`QueueStatistics.cs:31`): of one
waiting message, two being delivered and three deferred it says 6 pending, none of the others, none delivered,
and a total of 10 for 15. No RFC. Test: `The_statistics_count_the_messages_by_their_state`. Guard:
`An_empty_queue_has_nothing_to_count`.

Fixed: `IMailQueue.CountAsync`, which `FileMailQueue` answers from the state of its entries.

### O-69
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Every MX host of a domain is tried in one attempt** (`SMTPOutboundClient.cs:461`): 60 of 60. RFC
5321 §5.1: "there MAY also be a configurable limit on the number of alternate addresses that can be tried. In
any case, the SMTP client SHOULD try at least two addresses". Whoever owns a domain decides how many there are:
a few messages for one with hundreds of hosts that do not answer keep all deliveries of the relay. Test:
`The_hosts_tried_for_one_message_are_limited`; the case of a few hosts is the guard.

Fixed: `SmtpOutboundConfig.MaxAddressesTried`, 20, of all hosts together, and two at least.

### O-70
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The channel of new messages has whole messages in it, without a limit** (`FileMailQueue.cs:128`):
`Recover()` reads all that are due into it when the queue is opened (`:168`), and `EnqueueAsync` leaves each
there until somebody delivers it (`:247`). 150 messages of a megabyte were 306 and 298 MB; a queue larger than
the memory keeps a server from starting. No RFC says how much memory a queue may take. [O-65](#o-65) was the
same for the look at what is due. Tests: `A_queue_that_is_opened_does_not_hold_every_message_in_memory`,
`Messages_that_are_queued_are_not_all_kept_in_memory`; the cases of five messages are the guards.

Fixed: no more than 16 MB of them are kept; the others are on the disk, and whoever delivers is told to look
there. The processor takes no more than it has room for. What .NET keeps of the buffers a large message was
written with is some 100 MB, for five messages as for 150: the test has them made before it counts.

### O-71
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`IsOwnName` compares names** (`SMTPOutboundClient.cs:332`, `:1755`). RFC 5321 §5.1: "The relay host
MUST then inspect the list for any of the names or addresses by which it might be known in mail transactions. If
a matching record is found, all records at that preference level and higher-numbered ones MUST be discarded from
consideration". A domain that names the relay by another name has it deliver to itself, until a server counts
the hops. Test: `A_host_with_the_address_of_the_relay_is_the_relay`; the other two cases are the guards.

Fixed: the addresses of the hosts are compared with those of the relay's own name, which are asked for every five
minutes.

### O-72
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The text of a reply is logged as it came** (`SMTPOutboundClient.cs:514`, `:788`, `:801`, `:1312`).
RFC 5321 §4.2 has textstring = 1*(%d09 / %d32-126), so a reply has no control character but HT; what a log makes
of one that has, no RFC says. An ESC clears the terminal, a bare CR writes over the line before. Test:
`A_next_hop_writes_no_control_sequence_into_the_log`, two cases; the third is the guard.

Fixed: as [S-123](#s-123).

### O-73
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`GetDueAsync` reads each file to its end to see whether it is due** (`FileMailQueue.cs:308`), once a
minute: 50 waiting messages of a megabyte, none due and none changed, were 51.6 MB read. Ten thousand of them
would be ten gigabytes a minute. No RFC. Test: `A_look_at_the_queue_does_not_read_every_message`; the case of
two messages is the guard.

Fixed: what was read of an entry is kept, with the time and the length of its file, until one of them is another.

### O-74
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Nothing says that a directory has its queue already** (`FileMailQueue.cs:168`): a second one, in a
process that takes over the sockets of the first, takes a message that is being delivered for one a crash had
left, and delivers it as well. RFC 5321 §6.1: the receiver "is accepting responsibility for delivering or
relaying the message". The test takes an IOException at the opening for an answer, too. Test:
`A_message_that_is_being_delivered_is_not_taken_by_a_second_queue`. Guard:
`A_message_that_was_being_delivered_when_the_queue_was_closed_is_tried_again`.

Fixed: the queue keeps a file `.lock` open, and the second one is an `IOException`. After a crash the operating
system gives it free.

---

## DSN reports

What a relay owes the sender when it cannot deliver a message, keeps trying, or hands
it to a next hop that will not report delivery (RFC 3461 §5.2, §6), in the format of
RFC 3464 and RFC 6522. `BounceHandler` and `DsnGenerator`; the tests,
`OutboundClientTests.Dsn.cs`, send a message to a Hermod server with the DSN
parameters a client would give, let the QueueProcessor relay it to a scripted next
hop, and read the reports from the queue.

### D-1
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**Bounces had CR CR LF line ends** (`BounceHandler.GenerateBounceMessage`). The bounce
is built with `AppendLine` and then `Replace("\n", "\r\n")`: every CR LF of the
returned message - and on Windows every line of the bounce - becomes CR CR LF.
RFC 5322 §2.3: lines end in CR LF, CR and LF appear only together. Test:
`A_bounce_has_CR_LF_line_ends_only`.

Fixed: every report is built with CR LF from the start; the returned message's line ends are
made CR LF without touching any other character.

### D-2
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**Every bounce had the same Message-ID, and an invalid boundary.** The interpolation
`{UUIDv7.Generate:N}` lacks the call parentheses: it formats the method group, and
every bounce carries `Message-ID: <bounce.System.Func`1[System.Guid]@...>` - against
RFC 5322 §3.6.4, which makes it unique - and the boundary
`=_bounce_System.Func`1[System.Guid]`, whose "`", "[" and "]" are not bchars (RFC 2046
§5.1.1). Test: `Two_bounces_have_two_valid_Message_IDs_and_valid_boundaries`.

Fixed: a Message-ID and a boundary of their own for every report.

### D-3
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**NOTIFY did not decide whether a failure is reported.** `SendBounceAsync` never looks
at it. RFC 3461 §5.2.6 (b): "If a NOTIFY parameter was supplied for the recipient
which did not contain the value FAILURE, a DSN MUST NOT be issued for that
recipient." Tests: `A_failure_is_not_reported_when_NOTIFY_leaves_out_FAILURE` (NEVER,
SUCCESS, DELAY), and three guards with FAILURE or no NOTIFY.

Fixed: each recipient's own NOTIFY decides (`RecipientDsn.ReportsFailure`, `ReportsSuccess`,
`ReportsDelay`).

### D-4
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**A message could talk itself out of its bounce** (`IsBouncedMessage`). Any message
whose content contains "multipart/report", "message/delivery-status", "Auto-Submitted:
auto-replied" or "From: MAILER-DAEMON" - in the body too - is taken for a bounce and
fails without a word: a mail about DSNs, one quoting a vacation reply or a bounce.
RFC 3461 §5.2.6 (c): without NOTIFY "a 'failed' DSN MUST be issued", and RFC 5321 §6.1
has the relay report what it cannot deliver. Reports cannot loop anyway: they go out
with a null reverse-path, and a message with one gets no report (RFC 3461 §6). Tests:
`A_failure_is_reported_whatever_the_message_says`, three bodies.

Fixed: only a null reverse-path stops a report; `IsBouncedMessage` is gone.

### D-5
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**A message given up on was reported as delayed.** When the retries run out after
4xx answers, the bounce is a "soft" one: "Action: delayed", "Delivery will be
retried". It will not be. RFC 3461 §5.2.6: such a DSN's Action "MUST be 'failed'".
Test: `A_message_given_up_on_is_reported_as_failed`.

Fixed: a bounce is "Action: failed", whatever the last answer was.

### D-6
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**The Status was guessed, the Diagnostic-Code was not the reply** (`GetStatusCode`).
Any reply containing "550" becomes 5.1.1, "554" 5.7.1, and so on - "550 5.7.1 Relaying
denied" is reported as a bad mailbox. The Diagnostic-Code is the client's summary,
"550 No recipient accepted: 5.1.1 ...", or a reply with its code twice. RFC 3461 §6.3
(g) wants the status code, (i) the next hop's reply. Tests:
`A_bounce_carries_the_status_and_reply_of_the_next_hop`, four replies.

Fixed: the Status is the enhanced status code of the next hop's reply to that recipient, when
it is of the reply's class, else X.0.0; the Diagnostic-Code is that reply as it was.

### D-7
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**Original-Recipient was the Final-Recipient again, and ORCPT was ignored.** RFC 3461
§6.3 (d): "If the ORCPT parameter was provided for this recipient, the
Original-Recipient field MUST be supplied, with its value taken from the ORCPT
parameter. If no ORCPT parameter was provided for this recipient, the
Original-Recipient field MUST NOT appear." Tests:
`Original_Recipient_is_the_ORCPT_parameter`, `Without_ORCPT_there_is_no_Original_Recipient`.

Fixed: Original-Recipient from ORCPT, xtext decoded, and only from ORCPT.

### D-8
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**No Original-Envelope-Id in bounces.** RFC 3461 §6.3 (a): with ENVID on the MAIL
command "an Original-Envelope-ID field MUST be supplied", its xtext decoded; the
success DSN had it, undecoded. Test: `A_bounce_carries_the_ENVID`.

Fixed: Original-Envelope-Id from ENVID, xtext decoded (`DsnParser.DecodeXtext`), in every report.

### D-9
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**RET=HDRS was ignored**: the bounce returns the header and up to a hundred body lines
as a truncated message/rfc822. RFC 3461 §4.3: "HDRS requests that only the headers of
the message be returned." Test: `With_RET_HDRS_the_bounce_returns_the_header_only`.

Fixed: a failure returns the whole message unless RET=HDRS asked otherwise or it is above 1 MiB;
a report without a failure returns the header, as text/rfc822-headers.

### D-10
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**Delay notices** (`SendDelayNotificationAsync`) are plain text, not DSNs (RFC 3461 §6.2:
"A DSN is transmitted as a MIME message with a top-level content-type of
multipart/report"); they ignore NOTIFY - §5.2.5 (c): "If the NOTIFY parameter was
supplied which did not contain the DELAY keyword, a 'delayed' DSN MUST NOT be issued"
- and wait four hours whatever `QueueProcessorConfig.DelayNotificationAfter` says.
Tests: `A_delay_is_reported_as_a_delayed_DSN_when_asked_for`, and the guard
`A_delay_is_not_reported_when_NOTIFY_leaves_out_DELAY`.

Fixed: delay notices are DSNs with "Action: delayed" and Will-Retry-Until, for the recipients
whose NOTIFY includes DELAY or who gave none, when `DelayNotificationAfter` says it is time.

### D-11
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**A "relayed" DSN for every recipient** once one of them asked for SUCCESS: the queue
ORs the recipients' NOTIFY together, and `SendRelayNotificationAsync` reports on all.
RFC 3461 §5.2.2 (b), (e): a "relayed" DSN for the recipient that asked, none for one
that did not. Test: `Only_the_recipient_that_asked_gets_a_relayed_DSN`.

Fixed: a "relayed" DSN for the recipients that asked for SUCCESS, and only for them.

### D-12
**Closed** in [Vanaheimr/Hermod#134](https://github.com/Vanaheimr/Hermod/pull/134) (`a4eeab14`).
**The relay made up DSN parameters.** A message received without RET goes on with
"RET=FULL", a recipient without NOTIFY with "NOTIFY=FAILURE" - `DsnParser` fills in
defaults, and they are relayed as if given. RFC 3461 §5.2.1 (b): "If no RET parameter
was present in the MAIL command when the message was received, the RET parameter
MUST NOT be supplied when the message is relayed", and (c) the same for NOTIFY.
Tests: `A_relay_adds_no_RET_the_client_did_not_give`,
`A_relay_adds_no_NOTIFY_the_client_did_not_give`.

Fixed: NOTIFY and RET are nullable through the queue (`RecipientDsn.Notify`, `QueuedMail.Ret`,
`DsnParameters.Ret`) - null for "not given" - and only what was given is passed on.

### D-13
**Closed** in [Vanaheimr/Hermod#290](https://github.com/Vanaheimr/Hermod/pull/290)
(`8ac4ccb1`). **The bounce of an SMTPUTF8 message had UTF-8 where 7 bits are the rule**
(`DsnGenerator.cs:225`, `:246`, `:274`): the status part is always
message/delivery-status, and "Final-Recipient: rfc822; jörg@outbound.test" goes into it as
it is; the returned message is message/rfc822 with "Content-Transfer-Encoding: 8bit", its
Received field naming the recipient in UTF-8. RFC 3464 §2.1, message/delivery-status:
""7bit" encoding is sufficient and MUST be used"; RFC 6533 §4: "As the present standard
DSN format does not permit the return of undeliverable SMTPUTF8 messages, three new media
types have been defined" - message/global-delivery-status (§4.1), message/global and
message/global-headers; RFC 6532 §3.7: a message with "8-bit UTF-8 header values" is a
message/global message. Tests:
`The_status_of_a_UTF_8_recipient_is_a_message_global_delivery_status`,
`A_returned_message_with_UTF_8_header_values_is_message_global`.

Fixed: a status with UTF-8 in it is message/global-delivery-status, with
report-type=global-delivery-status and its UTF-8 addresses of the UTF-8 address type; a
returned message with UTF-8 header values is message/global, its header alone
message/global-headers.

### D-14
**Closed** in [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305)
(`b25dfc4d`). **The bounce of a REQUIRETLS message returned the whole message**
(`BounceHandler.cs:221`: the RET the message was received with; `DsnGenerator.cs:247`: the
whole message for a failure unless RET=HDRS). RFC 8689 §5: "If a REQUIRETLS message is
bounced, the server MUST behave as if RET=HDRS was present, as described in [RFC3461]. If
both RET=FULL and REQUIRETLS are present, the RET=FULL MUST be disregarded." The body of a
message that was to travel on TLS only goes back in a bounce that does not have to (D-15).
Test: `The_bounce_of_a_REQUIRETLS_message_returns_its_header_only` - with RET=FULL, without
RET.

Fixed: the reports on a queued message that requires TLS are generated with RET=HDRS.

### D-15
**Closed** in [Vanaheimr/Hermod#305](https://github.com/Vanaheimr/Hermod/pull/305)
(`b25dfc4d`). **The bounce of a REQUIRETLS message was queued without REQUIRETLS**
(`BounceHandler.cs:224`, `:239`: the report is queued with its envelope, and RequireTls
left false). RFC 8689 §5: non-delivery messages "MUST be protected in the same manner as
the original message. All non-delivery messages resulting from messages with the REQUIRETLS
SMTP option, whether resulting from a REQUIRETLS error or some other issue, MUST also specify
the REQUIRETLS SMTP option unless redacted as described below" - the header of the message,
which the bounce returns, goes to the sender in cleartext, if the sender's MX host offers no
STARTTLS. Test: `The_bounce_of_a_REQUIRETLS_message_requires_TLS`.

Fixed: every report on such a message - bounce, delay, relayed - is queued with
RequireTls, and goes with REQUIRETLS where the next hop offers it (O-26).

### D-16
**Closed** in [Vanaheimr/Hermod#334](https://github.com/Vanaheimr/Hermod/pull/334) (`531ffcf2`). **A multi-line reply of the next hop lost its reply codes in Diagnostic-Code,
and made a line of more than 998 characters** (`SMTPConnection.cs:59`, `:65`: the text of a
reply is the text of its lines without their codes, joined by a space, and "code text" one
line; `SMTPOutboundClient.cs:908`: so a recipient's outcome keeps it; `DsnGenerator.cs:390`:
the Diagnostic-Code is put on one line). RFC 3461 §9.2, the "smtp" diagnostic-type:
diagnostic-code = *( 3*DIGIT "-" *text ) 3*DIGIT SPACE *text - "For a single-line SMTP reply
to an SMTP command, the diagnostic-code SHOULD be an exact transcription of the reply. For
multi-line SMTP replies, it is necessary to insert a SPACE before each line after the
first", the example "550-mailbox unavailable" folded onto " 550 user has moved with no
forwarding address". The reply `550-5.1.1 mailbox unavailable` / `550 5.1.1 user has moved
with no forwarding address` is written `smtp; 550 5.1.1 mailbox unavailable 5.1.1 user has
moved with no forwarding address` - one reply line that the next hop never sent, in the
bounce, the delayed and the relayed DSN alike. And on one line: three reply lines of 500
octets, each within RFC 5321 §4.5.3.1.5 ("The maximum total length of a reply line including
the reply code and the <CRLF> is 512 octets"), make a line of 1511 characters in the bounce -
RFC 5322 §2.1.1: "Each line of characters MUST be no more than 998 characters". Tests:
`A_multi_line_reply_is_transcribed_line_by_line` - the bounce, of a reply to RCPT, to MAIL,
to the end of the data, the delayed DSN, the relayed DSN;
`A_reply_of_three_long_lines_makes_no_line_longer_than_998_characters`; guard:
`A_single_line_reply_is_transcribed_exactly`.

Fixed: `SMTPReply.Transcript` is the reply as it was received, every line with its code; a
recipient's outcome keeps it, a refusal of MAIL, DATA or the message and the reply that takes
the message keep it as their text. `DsnGenerator` writes every line of it on a line of its
own, after CR LF SPACE, and folds a line too long for one at a space within it (RFC 5322
§2.2.3), which unfolding takes back exactly.

### D-17
**Closed** in [Vanaheimr/Hermod#334](https://github.com/Vanaheimr/Hermod/pull/334) (`531ffcf2`). **The Remote-MTA of a next hop known by its address was no domain-literal**
(`DsnGenerator.cs:317`: `Remote-MTA: dns;` and the next hop as the relay was given it -
`SMTPOutboundClient.cs:186`, a smart host as configured). RFC 3461 §6.3 (h): "the Remote-MTA
field MUST be supplied for each of those recipients. The mta-name-type subfields of those
Remote-MTA fields will be "dns""; §9.3: "MTA names of type "dns" SHOULD be valid Internet
domain names. If such domain names are not available, a domain-literal containing the
internet protocol address is acceptable", domain-literal = "[" 1*3DIGIT 3("." 1*3DIGIT) "]".
A smart host given as 127.0.0.1 is written `Remote-MTA: dns; 127.0.0.1`, a domain name it is
not; `dns; [127.0.0.1]` says what it is. Tests:
`The_Remote_MTA_of_a_next_hop_given_as_an_address_is_a_domain_literal` - the bounce, the
relayed DSN.

Fixed: `DsnGenerator.MtaName` writes an address as a domain-literal, `[192.0.2.1]`, or
`[IPv6:2001:db8::1]` (RFC 5321 §4.1.3); a name, or a literal, as it is.

### D-18
**Closed** in [Vanaheimr/Hermod#413](https://github.com/Vanaheimr/Hermod/pull/413) (`23079ce1`). **The DSN of a message the queue stored here said "relayed"**
(`QueueProcessor.cs:381`: any success of an attempt makes a relayed DSN, where the next hop does
not offer DSN; `LocalDelivery.cs:61`: a local delivery is a success of no next hop that offers
DSN, its remote MTA "local mail store"; `BounceHandler.cs:99` to `:103`). RFC 3461 §5.2.2: of a
message "successfully delivered to the recipient's mailbox", with NOTIFY=SUCCESS, "a
"delivered" DSN MUST be issued"; RFC 3464 §2.3.3: "relayed" is for a message "relayed or
gatewayed into an environment that does not accept responsibility for generating DSNs upon
successful delivery"; §2.3.5: Remote-MTA is the MTA "that reported the delivery status", by
its mta-name-type; §2.3.6: Diagnostic-Code is "the actual diagnostic code issued by the mail
transport". A message an application queues for a local recipient with NOTIFY=SUCCESS is
stored here, and its DSN says `Action: relayed`, `Remote-MTA: dns; local mail store` - no
domain name -, and `Diagnostic-Code: smtp; 250 2.0.0 stored here, as 1` - a reply no SMTP
server gave. Tests: `The_DSN_of_a_message_the_queue_stored_here_says_delivered`,
`The_DSN_of_a_message_the_queue_stored_here_names_no_remote_MTA`; guard:
`The_DSN_of_a_message_relayed_to_a_next_hop_without_DSN_says_relayed`.

Fixed: a message the queue stored here gets a delivered DSN
(`BounceHandler.SendDeliveredNotificationAsync`), with no Remote-MTA and no Diagnostic-Code, as a
message delivered over SMTP does; one handed to a next hop without DSN still gets a relayed one.

### D-19
**Closed** in [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) (`aff1427b`). **The close delimiter of a DSN came right after a returned message whose last line
was one control character, with no CRLF after it** (`DsnGenerator.cs:266`: `if (wholeMessage &&
!message.EndsWith("\r\n")) Line();` - `String.EndsWith(String)`, a comparison under the current
culture, whose collation gives a control character, a ZERO WIDTH SPACE or a SOFT HYPHEN no
weight; `:246`: the header of a message with no empty line is judged by the same comparison).
RFC 2046 §5.1.1: "The boundary delimiter MUST occur at the beginning of a line, i.e., following
a CRLF, and the initial CRLF is considered to be attached to the boundary delimiter line rather
than part of the preceding part." RFC 3461 §6.2: "The third component of the multipart/report
consists of the original message or some portion thereof." A message whose last line of text
has no CRLF gets one before the close delimiter. A last line of a DOS end-of-file (1A), an ESC,
a DEL, a U+200B or a U+00AD did not: "Report attached.\r\n\x1A--=_dsn_…--" - the close
delimiter is no line of its own, and the report has none. Tests:
`The_close_delimiter_of_a_DSN_follows_a_CRLF_after_a_last_line_of_a_control_character` - 1A,
ESC, DEL, U+200B, U+00AD; guard: `The_close_delimiter_of_a_DSN_is_on_a_line_of_its_own` - text
without a CRLF, a message ending in one, 1A on a line that ends in one.

Fixed: both places ask ordinally whether the message, or its header, ends in CR LF.

### D-20
**Closed** in [Vanaheimr/Hermod#480](https://github.com/Vanaheimr/Hermod/pull/480) (`71eff405`). **A text that began with the digits of the reply code and a character a culture passes
over was taken for one that began with the code** (`DsnGenerator.cs:378`: `text.StartsWith(code +
" ") || text.StartsWith(code + "-")`, `String.StartsWith(String)`, which compares by the current
culture; a zero width space, a zero width joiner and a soft hyphen weigh nothing there).
`DsnGenerator.Reply(550, "5\u200B50 No such user")` returns the text as it is - no reply code in
front - where it returns `550 No such user` for `No such user`; `5\u00AD50 ...`, `\u200B550 ...`
and `55\u200D0-...` alike. `BounceHandler` writes what it returns into the Diagnostic-Code of a
DSN (`BounceHandler.cs:94`, `:324`); the replies of a next hop reach it with their code in front,
an application's own text without. RFC 3461 §9.2: "An SMTP diagnostic-code is of the form *(
3*DIGIT "-" *text ) 3*DIGIT SPACE *text". Tests:
`A_text_that_does_not_begin_with_the_reply_code_gets_it` - four cases; guards:
`The_reply_a_DSN_transcribes_begins_with_its_code` - three cases.

Fixed: `Reply` compares ordinally; a text with such a character among the digits gets the
reply code in front.

### D-21
**Closed** in [Vanaheimr/Hermod#541](https://github.com/Vanaheimr/Hermod/pull/541) (`26e50044`).
**A bounce returned an internationalized message whose UTF-8 is in the header fields of
its body parts as message/rfc822** (`DsnGenerator.cs:248`: UTF-8 is looked for in the header section
only). RFC 6532 §3.7: a message is a "message/global message" if "it contains 8-bit UTF-8 header
values", or if "it contains 8-bit UTF-8 values in the header fields of body parts"; RFC 6533 §4.2
has message/global for returning one. The message of O-40, refused by the next hop with 550, comes
back in a part `Content-Type: message/rfc822`, where one with UTF-8 in its Subject is
message/global since D-13. Test:
`A_returned_message_with_UTF_8_in_the_header_of_a_part_is_message_global`, two cases. Guard:
`A_returned_message_with_UTF_8_in_the_text_of_a_part_is_message_rfc822`. With RET=HDRS only the
header section is returned, which is US-ASCII here: text/rfc822-headers is right.

Fixed: the parts are looked at as well, and such a message comes back as message/global.

### D-22
**Closed** in [Vanaheimr/Hermod#542](https://github.com/Vanaheimr/Hermod/pull/542) (`ba75e48c`).
**A returned message with UTF-8 in its header fields goes back in 8bit to a server that
does not offer SMTPUTF8** (`DsnGenerator.cs:263`: "Content-Transfer-Encoding: 8bit", whoever the
report goes to). RFC 6533 §4.5, on returning an undeliverable SMTPUTF8 message: "If the return-path
SMTP server does not support SMTPUTF8, then the undeliverable body part and headers MUST be encoded
using a 7-bit Content-Transfer-Encoding such as "base64" or "quoted-printable""; "Otherwise, "8bit"
Content-Transfer-Encoding can be used". The report is written before anybody knows what that server
offers, and the relay sends it with BODY=8BITMIME and no SMTPUTF8, the UTF-8 header fields in it as
they are. Test: `A_returned_SMTPUTF8_message_is_encoded_for_a_server_without_SMTPUTF8` - UTF-8 in
the header, in the header of which RET=HDRS returns no more, and in the header of a part. Guards:
the same three to a server with SMTPUTF8, which gets what was sent, encoded or not. The status part
is left open: §4.5 names what is undeliverable, and §6.4 wants 8bit for
message/global-delivery-status "unless it is sent over a 7-bit transport environment".

Fixed: the relay fits a report of its own to what the server offers, after EHLO
(`DsnTransferEncoding`). Without SMTPUTF8, message/global and message/global-headers go in
quoted-printable. The queue keeps what is such a report (`QueuedMail.IsReport`); the messages of
others, their reports included, are not touched.

### D-23
**Closed** in [Vanaheimr/Hermod#542](https://github.com/Vanaheimr/Hermod/pull/542) (`ba75e48c`).
**A report that needs 8BITMIME or BINARYMIME is lost at a server that does not offer it**
(`SMTPOutboundClient.cs:1002`, `:1011`: 5.6.3, a permanent failure). For any other message that is
an answer, for its sender is told. A report has a null reverse-path, so that nobody is, and the
sender of the message takes it for delivered. RFC 5321 §6.1: "If there is a delivery failure
after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message".
RFC 6522 §3 has the way out: "When 8-bit or binary data not encoded in a
7-bit form is to be returned, and the return path is not guaranteed to be 8-bit or binary capable,
two options are available. The original message MAY be re-encoded into a legal 7-bit MIME message or
the text/rfc822-headers media type MAY be used to return only the original message headers."

BINARYMIME is the one that matters. A line of more than 998 octets makes a message binary data - HTML
written in one line will do -, and Postfix 3.10, for one, offers CHUNKING but no BINARYMIME. Hermod
takes the message over DATA; the next hop does not get it, 5.6.3; and the report, which has the line
in it, does not get back for the same reason. Without 8BITMIME it takes no more than an umlaut: in
the text of the message, in the address of the recipient, or in the reply of the next hop to a
message all in US-ASCII. Test: `A_report_reaches_a_server_that_takes_less_than_the_message_needed`,
these five; the report arrives, with nothing in it that the server did not offer to take, and names
the recipient and the status. Guards: a message in US-ASCII, and an 8-bit one with RET=HDRS, get
back to a server without 8BITMIME; and
`An_8_bit_message_is_returned_as_it_was_to_a_server_with_8BITMIME`.

What a fix has to weigh: message/rfc822 and message/delivery-status take no base64 and no
quoted-printable (RFC 2046 §5.2.1, RFC 3464 §2.1), so that a returned message/rfc822 is encoded part
by part, or its header alone is returned. And the header of an 8-bit message may have 8-bit octets
in it as well.

Fixed: what the server cannot take goes in quoted-printable, and of a message/rfc822 the header
alone is returned, as text/rfc822-headers, whatever RET says. A report that was changed is signed
anew. Left as it is: a message/delivery-status with a line of more than 998 octets and no space in
it to fold at, which has to be 7bit and is still not delivered; and the reports that an older
Hermod queued, which are not marked as such.

### D-24
**Closed** in [Vanaheimr/Hermod#545](https://github.com/Vanaheimr/Hermod/pull/545) (`b6f9e1b3`).
**What the relay found out itself is reported as a reply of the next hop**
(`BounceHandler.cs:342`: whatever has a reply code is "smtp;" and gets the Remote-MTA of the result;
`SMTPOutboundClient.cs:1045`, for one: a code and a text of the relay's own, with the name of the next
hop). RFC 3464 §2.3.6: "When interpreting a DSN, the presence of a Remote-MTA field indicates that
the Diagnostic Code was issued by the Remote MTA. The absence of a Remote-MTA indicates that the
Diagnostic Code was issued by the Reporting MTA." A next hop that offers no 8BITMIME is not even
asked; the report has `Remote-MTA: dns; [127.0.0.1]` and `Diagnostic-Code: smtp; 554 5.6.3 127.0.0.1
does not offer 8BITMIME, and the message has 8-bit content`, and in the log of that host, where the
sender sends its postmaster to look, there is no 554. Test:
`What_the_relay_found_out_is_not_reported_as_the_next_hops_reply`, nine cases: no 8BITMIME, no
BINARYMIME, no SMTPUTF8, no REQUIRETLS, no STARTTLS, a STARTTLS refused - "454 STARTTLS required but
failed: 454 4.7.0 ...", a reply in a reply -, a certificate not trusted, no AUTH, and a session
refused at one address while the other was not reached, where a 554 has become a 451. A report
passes that has no Remote-MTA, or no Diagnostic-Code, or in it a reply the next hop gave.

And of a next hop whose TLSA records could not be looked up (`:594`), which the relay never
connected to: §2.3.5, Remote-MTA "MUST NOT be included if no remote MTA was involved in the attempted
delivery of the message to that recipient". Test:
`A_next_hop_that_was_never_connected_to_is_not_named_as_Remote_MTA`. Guards:
`A_refusal_of_the_next_hop_is_reported_as_its_reply` - to the connection, to MAIL, to RCPT, for good
and for now.

What a fix has to weigh: RFC 3461 §6.3 (h), (i) wants both fields in a DSN "resulting from attempts
to relay a message to one or more recipients via SMTP", the Diagnostic-Code of type "smtp" - which
§9.2 has for "reporting SMTP reply-codes", and there is no reply here to report. A Diagnostic-Code of
a type of the relay's own, "X-Hermod", without a Remote-MTA, is what it writes already for a
connection that failed. Postfix 3.10 has the same two forms in its `bounce`:
`Diagnostic-Code: %s; %s` and, with its own name, `Diagnostic-Code: X-%s; %s`.

Fixed: a result says whether the relay found it out itself (`SendResult.OwnFinding`), and such a one
is reported as "X-Hermod;" without a Remote-MTA; the Status is what it was. So are a null MX and a
domain that does not exist, which were "smtp; 556 ..." without a Remote-MTA before.

### D-25
**Closed** in [Vanaheimr/Hermod#545](https://github.com/Vanaheimr/Hermod/pull/545) (`b6f9e1b3`).
**A session refused in several lines is transcribed as one**
(`SMTPOutboundClient.cs:779`, `:797`, `:940`, `:998`: the reply as `SMTPReply.ToString` has it, "as a
one-line reply would read"). What D-16 was for the replies to MAIL, RCPT, DATA and the message still
holds for those before them. RFC 3461 §9.2: "For
multi-line SMTP replies, it is necessary to insert a SPACE before each line after the first", the
example "550-mailbox unavailable" and on the next line " 550 user has moved with no forwarding
address". The greeting `554-5.7.1 no SMTP service for you` / `554 5.7.1 see
https://mx.outbound.test/why` is written `smtp; 554 5.7.1 no SMTP service for you 5.7.1 see
https://mx.outbound.test/why`, a line the next hop never sent. Test:
`A_session_refused_in_several_lines_is_transcribed_line_by_line` - the greeting, for good and for
now, EHLO, EHLO inside TLS, AUTH.

Fixed: these replies are transcribed as those to MAIL, RCPT and the message are. And the reply to
the end of the message is judged by its last line, no longer by its first.

### D-26
**Closed** in [Vanaheimr/Hermod#548](https://github.com/Vanaheimr/Hermod/pull/548) (`ac36766a`).
**A report is never written when the relay ends right after the attempt**
(`QueueProcessor.cs:470` and `:472`, `:437` and `:439`, `:369` and `:371`, `:671` and `:673`, `:508` and
`:514`, `:414` and `:421`, `:423`: the message is noted as failed or delivered, then the report is
queued). RFC 5321 §6.1: "If there is a delivery failure after acceptance of a message, the
receiver-SMTP MUST formulate and mail a notification message". RFC 3461 §5.2.2 (b): "the client MUST
issue a "relayed" DSN for that recipient", if NOTIFY had SUCCESS and the next hop has no DSN. A relay
that crashes between the two, or is stopped there (see [O-41](#o-41)), does not come back to it: when
the queue is opened again, a message in `queue/failed` or `queue/delivered` is done, and its sender
learns nothing. With several recipients refused, each has a bounce of its own, and the later ones are
lost with a crash after the first. Test: `A_report_owed_to_the_sender_survives_the_end_of_the_relay`,
eight cases of a crash - one recipient refused, one of two, two of three, refused for now for the last
time, a mail store that failed for the last time, a message held back until its time was up, a
"relayed" and a "delivered" DSN - and three of a relay that is stopped.

Fixed: every report is queued before the message is noted as failed or delivered, and a stopped relay
writes them before it ends. What that costs: a crash between the two leaves the message waiting as
well, and it is tried once more - those who have it get it twice, and the sender may get a second
report. §6.1 prefers that to losing one; a queue entry that says which recipients are done would need
neither.

### D-27
**Closed** in [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) (`22a63976`).
**A bounce of a relay named in U-labels is an internationalized message**
(`DsnGenerator.cs:206`, `:210`, `:301`: From, Message-ID and Reporting-MTA have `_config.Hostname` as it is).
RFC 5321 §6.1: "If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST
formulate and mail a notification message". RFC 6531 §3.2: to a server that does not offer SMTPUTF8, the
client "MUST NOT transmit a mail message containing internationalized mail headers" - and the relay keeps to
that with its own bounce: "553 5.6.7 ... does not offer SMTPUTF8, which the message needs". A bounce that
cannot be delivered is not reported to anybody: the sender of a message in ASCII, from an address in ASCII,
does not learn that it did not arrive. The status part is message/global-delivery-status for the same reason
(D-13). "The internationalized domain name in A-label form", §3.2 goes on, is not internationalized: S-36
and O-18 were the same name in the greeting and in EHLO. Tests:
`A_bounce_arrives_at_a_server_without_SMTPUTF8`, one case, `A_bounce_names_the_relay_in_A_labels`, three
cases. Guards: the other cases of both - the relay named in A-labels.

Fixed: `DsnGenerator` has the relay's name in A-labels, and the next hop's in Remote-MTA and in the text too.

### D-28
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`StatusOf` makes the class of the status from the reply** (`DsnGenerator.cs:360`), also where a 250
was the failure: to DATA, which only 354 answers. RFC 3463 §3.1, of 2.XXX.XXX: "Success specifies that the DSN
is reporting a positive delivery action." A report with "Action: failed" and "Status: 2.0.0" is counted by
software as one or the other. Test: `A_failure_has_no_status_of_a_success`, two cases. Guard:
`A_failure_has_the_status_of_the_refusal`, two cases.

Fixed: a reply of the class 2 is no failure, and its class is not used: the status is 5.0.0 or 4.0.0, by what
became of the message.

### D-29
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**An ORCPT of the type utf-8 goes into `Original-Recipient` as it came** (`DsnGenerator.cs:322`), also
in a message/global-delivery-status. A SHOULD - RFC 6533 §3: "When the ORCPT parameter is placed in a
message/global-delivery-status "Original-Recipient:" field, the utf-8-addr-xtext form of the UTF-8 address type
SHOULD be converted to the utf-8-address form". Test: `The_original_recipient_of_a_UTF_8_address_is_in_UTF_8`,
three of its five cases.

Fixed: in a message/global-delivery-status the address is in UTF-8. In a message/delivery-status it stays in its
7-bit form.

### D-30
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Only the message that tries the destination has a delay notice** (`QueueProcessor.cs:979`): the
others that wait for the same destination are put off without one. RFC 3461 §5.2.5: the MTA "MAY issue a
"delayed" DSN" - no requirement, but the relay that is set to do so does it for one sender of many. Test:
`The_sender_of_every_message_that_waits_hears_of_the_delay`; its other case is the guard.

Fixed: a message that is put off goes the same way as the one that was tried.

### D-31
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`SendLocalDeliveryNotificationAsync` is not told of it** (`BounceHandler.cs:180`, called at
`SMTPSession.cs:2147`). RFC 8689 §5 has non-delivery messages "be protected in the same manner as the original
message", since they have its header in them; of the report on a delivery it does not speak, and that has the
same header. Test: `The_report_on_a_local_delivery_is_protected_as_the_message_was`; its other case is the
guard.

Fixed: it is told, and sends the report with REQUIRETLS and the header of the message alone.

---

## MTA-STS

RFC 8461, as `MtaStsResolver` and `SMTPOutboundClient` apply it. Before the fix only M-1
could be tested from outside: the resolver fetched policies with an `HttpClient` of its
own, through the system resolver and trust store. The fix added
`SmtpOutboundConfig.MtaStsHttpHandler`; `MtaStsTests` and `OutboundClientTests.Policies.cs`
serve policies through it (`MtaStsPolicyHost`), with the stub DNS for the TXT and MX
records.

### M-1
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**`*` matched any number of labels, and none** (`MtaStsPolicy.MatchesMx`):
"*.example.com" allows "example.com" and "foo.bar.example.com". RFC 8461 §4.1: "the
wildcard character '*' may only be used to match the entire left-most label in the
presented identifier. Thus, the mx pattern '*.example.com' matches 'mail.example.com'
but not 'example.com' or 'foo.bar.example.com'." Under enforce, mail can go to hosts
the domain never named. Tests: `MtaStsTests.An_mx_pattern_matches_as_RFC_8461_says`,
seven patterns.

Fixed: "*." stands for exactly the left-most label; case and a trailing dot do not matter.

### M-2
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**Any TXT record containing "v=STSv1" announced a policy** (`LookupMtaStsTxtAsync`):
"id=1; v=STSv1", "v=STSv10; ...", one of two records, one without an id. RFC 8461
§3.1: "records that do not begin with 'v=STSv1;' are discarded. If the number of
resulting records is not one, or if the resulting record is syntactically invalid,
senders MUST assume the recipient domain does not have an available MTA-STS Policy."

Fixed: exactly one record, beginning with "v=STSv1", an id of 1 to 32 letters and digits, every
other field a well-formed extension. Tests: `MtaStsTests.Only_one_valid_TXT_record_announces_a_policy`,
seven records.

### M-3
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**A policy needed nothing but a mode** (`ParsePolicy`): no version, no max_age (a day
is assumed), an enforce policy without a single mx - which then allows every MX -
and a repeated field counts the last time. RFC 8461 §3.2: version, mode and max_age
"required once", mx "required at least once, except when mode is 'none'"; of a
repeated field "all entries except for the first SHALL be ignored". And "senders
SHOULD validate that the media type is 'text/plain'", which nothing does.

Fixed: a policy that is not one is no policy; max_age is capped at 31557600 seconds; only
text/plain is taken. Tests: `Only_a_valid_policy_counts` (six policies),
`A_policy_that_is_not_text_plain_does_not_count`, `A_max_age_above_a_year_is_a_year`.

### M-4
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**Redirects were followed**: the resolver's `HttpClient` has the default handler. RFC
8461 §3.3: "HTTP 3xx redirects MUST NOT be followed".

Fixed: the resolver's own handler follows no redirects, only a 200 counts, and a policy that a
handler of the operator's (`SmtpOutboundConfig.MtaStsHttpHandler`) reached through a redirect is
not taken. Tests: `A_redirect_is_not_a_policy` (a guard), `A_policy_reached_through_a_redirect_is_not_taken`.

### M-5
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**A new policy went unseen, and no matching MX failed for good.** A cached policy is
used until its max_age without a look at the TXT record, so a domain's new policy
stays unknown for weeks; and when no MX matches an enforce policy, the delivery is a
permanent "550 MTA-STS policy violation" and a bounce at once. RFC 8461 §5: "a
compliant MTA MUST NOT permanently fail to deliver messages before checking, via DNS,
for the presence of an updated policy ... MTAs SHOULD treat such failures as
transient errors".

Fixed: the TXT record is looked at on every attempt - a new id fetches the new policy, the cached
one applies when no live one can be had - and no allowed MX is `451 4.7.5`, tried again. Tests:
`A_new_policy_id_fetches_the_new_policy`, `The_cached_policy_applies_when_no_live_one_can_be_had`
(a guard), `OutboundClientTests.No_MX_the_MTA_STS_policy_allows_is_a_temporary_failure`.

### M-6
**Closed** in [Vanaheimr/Hermod#135](https://github.com/Vanaheimr/Hermod/pull/135) (`8975ddc2`).
**Through a smart host, the recipient domain's policy was applied to the smart
host**: its enforce mode demands TLS with a valid certificate of the relay, which the
policy does not name. RFC 8461 §3.4: "compliant senders MUST treat the smart host
domain as the Policy Domain".

Fixed: the smart host's own policy applies, its mx patterns included; an address literal has
none. Test: `OutboundClientTests.Through_a_smart_host_the_recipient_domains_policy_does_not_apply`.

### M-7
**Closed** in [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) (`1823f7af`). **A policy host that failed was asked again at every delivery**
(`MtaStsResolver.cs:146` to `:148`). RFC 8461 §3.3: "In the case where the HTTPS GET fails,
implementers SHOULD limit further attempts to a period of five minutes or longer per version
ID, to avoid overwhelming resource-constrained recipients with cascading failures." A GET that
failed leaves nothing behind: the next delivery to the domain finds the same id in the TXT
record, no policy in the cache, and asks the policy host again - three deliveries in a row,
three GETs, for a policy host that answered 500 and for one that answered 404. Test:
`MtaStsTests.A_policy_that_could_not_be_fetched_is_not_fetched_again_at_once`, two cases;
guard: `After_a_fetch_that_failed_a_new_policy_id_is_fetched_at_once` - the limit is per id.

Fixed: the failure of an id is remembered for five minutes; until then the cached policy, if
there is one, applies, else the policy that could not be had; a new id is fetched at once.

### M-8
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **An IPv6 address literal was looked up for an MTA-STS policy**
(`SMTPOutboundClient.cs:161`: a literal is recognized when `IPAddress.TryParse` takes what is
left with the brackets trimmed, which "IPv6:2001:db8::1" is not). RFC 8461 §1.1: "Policy
Domain: The domain for which an MTA-STS Policy is defined. This is the next-hop domain"; §3.4:
"This specification does not provide a means of associating policies with email addresses that
employ Address Literals". For you@[IPv6:::1] the relay asked for the TXT record
"_mta-sts.[ipv6:::1]" - a name that is none, sent to the resolver with every message. Test:
`No_MTA_STS_policy_is_looked_for_at_an_address_literal`, the IPv6 case; the IPv4 case is a
guard.

Fixed: no host in brackets, and no address, is looked up for an MTA-STS policy.

### M-9
**Closed** in [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) (`80cc4873`). **A cached policy was not refreshed before it expired** (`MtaStsResolver.cs:139`: a
cached policy whose id the TXT record still names is returned as it is, until its max_age has
passed). RFC 8461 §3.3: "MTAs SHOULD proactively refresh cached policies before they expire; a
suggested refresh frequency is once per day"; §10.2: "implementers SHOULD NOT wait until a
cached policy has expired before checking for an update", by "fetching the current live policy
in a background task that runs daily or weekly, regardless of the state of the "_mta-sts" TXT
record". A policy of max_age one week was fetched once, and not again before the week was
over; whoever keeps the policy host from answering at that moment - the attack §10.2 describes
- removes the policy, and the relay delivers without it. On the eighth day of a policy fetched
on the first, its policy host failing after the second, there was no policy, where one
refreshed on the second day would still apply. Tests:
`A_cached_policy_is_refreshed_before_it_expires`,
`A_refreshed_policy_outlives_a_policy_host_that_fails_afterwards`; guard:
`A_refresh_that_fails_leaves_the_cached_policy_in_force`.

Fixed: a cached policy is fetched again once a day, whatever the TXT record says; a refresh
that succeeds renews its max_age, one that fails leaves it in force and is held back five
minutes, as any fetch of an id that failed (M-7).

### M-10
**Closed** in [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) (`80cc4873`). **A policy without a media type counted** (`MtaStsResolver.cs:230`: only a media
type that is there and not text/plain is refused). RFC 8461 §3.2: "senders SHOULD validate that
the media type is "text/plain" to guard against cases where web servers allow untrusted users
to host non-text content (typically, HTML or images) at a user-defined path". An answer without
a Content-Type was taken as a policy - of no media type, not text/plain: RFC 9110 §8.3, without
one the recipient "MAY either assume a media type of "application/octet-stream" ... or examine
the data to determine its type". Test: `A_policy_without_a_media_type_does_not_count`.

Fixed: an answer without a Content-Type is `sts-policy-invalid`, "no media type".

### M-11
**Closed** in [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) (`80cc4873`). **A policy whose charset parameter was not UTF-8 or US-ASCII was read in that
charset** (`MtaStsResolver.cs:236`: `ReadAsStringAsync` decodes the body in the charset the
Content-Type names). RFC 8461 §3.2: "All parameters other than charset=utf-8 or
charset=us-ascii are ignored." The policy is ASCII, as its grammar has it, and UTF-8 at most in
the value of an extension field. `text/plain; charset=utf-16` made it unreadable, and a charset
the platform does not know, `charset=x-unknown`, made reading it fail: either way the relay went
on without the policy. Test: `A_policy_of_text_plain_counts_whatever_its_parameters`, the two;
guards: charset=utf-8, charset=us-ascii, charset=iso-8859-1, format=flowed, `Text/Plain`.

Fixed: the policy is read as UTF-8, whatever the charset parameter says - a byte order mark
skipped, as before; octets that are no UTF-8 are `sts-policy-invalid`, "not UTF-8".

### M-12
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The platform falls back to the common name** (`SMTPOutboundClient.cs:1793`, and the certificate of
the policy host in `MtaStsResolver.cs`, which no test reaches from outside). RFC 8461 §4.2: "The certificate
MUST have a subject alternative name (SAN) [RFC5280] with a DNS-ID [RFC6125] matching the hostname"; RFC 9525
§2: "The Common Name RDN MUST NOT be used to identify a service because it is not strongly typed". Tests:
`Under_an_enforced_policy_the_subjectAltName_names_the_host`,
`In_testing_mode_a_certificate_without_subjectAltName_is_reported`, three cases. Guards: certificates that name
the host in the subjectAltName, and others.

Fixed: where an MTA-STS policy applies, the certificate needs a DNS name in its subjectAltName that matches the
host (`MtaStsResolver.NamesHost`), and so does the one of the policy host.

### M-13
**Closed** in [Vanaheimr/Hermod@cfcb2c3c](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).
**The same as [V-61](#v-61)**. RFC 8461 §3.1: "The "_mta-sts" record MAY return a CNAME that points
(directly or via other CNAMEs) to a TXT record, in which case senders MUST follow the CNAME pointers", and the
example of §8.2 is an alias to the "_mta-sts" of a provider. The policy is "none", and mail goes to whoever
answers. Test: `A_delegated_policy_is_followed`, two of its four cases.

Fixed with [V-61](#v-61).

### M-14
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**With a secure TLSA record set of no usable record, the certificate is not looked at**
(`SMTPOutboundClient.cs:999`), whatever MTA-STS asks for. RFC 7672 §2.2: "authentication is not required" - by
DANE. RFC 8461 §5: "Sending MTAs MUST NOT deliver the message to hosts that fail MX matching or certificate
validation or that do not support STARTTLS". §2 has MTA-STS not override a DANE validation that failed, and here
none has. Test: `An_enforced_policy_holds_beside_unusable_TLSA_records`; the other three cases are the guards.

Fixed: where the policy is enforced, the certificate is checked as if there were no TLSA record. So it is for a
relay that wants a valid one everywhere.

---

## DANE

RFC 7672 on the relay (`DaneResolver`, `DaneAuthenticator`, `SMTPOutboundClient`).
`DaneResolverTests` signs a zone for the test and gives the resolver its trust anchor;
for N-3 and N-4 the outbound client trusts such a zone through
`SmtpOutboundConfig.DnssecTrustAnchors`, which the fix added, and delivers to a smart
host "localhost" whose certificate - and chain - the scripted server presents
(`OutboundClientTests.Policies.cs`).

### N-1
**Closed** in [Vanaheimr/Hermod#144](https://github.com/Vanaheimr/Hermod/pull/144) (`d0ddcc3f`), after the DNS fixes
[#139](https://github.com/Vanaheimr/Hermod/pull/139) to [#141](https://github.com/Vanaheimr/Hermod/pull/141).
**A failed TLSA lookup was taken as "no TLSA records"** (`ResolveTlsaAsync`): an
exception becomes `DaneResult.None`, a SERVFAIL an empty answer, and the message goes
out with opportunistic TLS. RFC 7672 §2.1.2: "If any DNS queries used to locate TLSA
records fail ... the SMTP client MUST treat that server as unreachable and MUST NOT
deliver the message via that server." Tests:
`A_failed_TLSA_lookup_defers_delivery` (SERVFAIL, timeout), and the guard
`A_signed_TLSA_record_is_secure`.

Not fixed at first, and for a reason. Deferring on every failed lookup is safe only with
the check of §2.2.2 before it - TLSA is asked only for hosts whose address records
are signed, because nameservers of some large unsigned providers answer TLSA queries
with SERVFAIL - and that check, like N-2, needs a DNS stack whose answers can be
trusted. Tried against the real DNS with the root anchor (2026-10-04, 1.1.1.1),
Hermod's is not there yet:

- with the query cache on (the default), an answer from the cache has lost its
  RRSIGs: `_25._tcp.mail.sys4.de` validates "secure" when asked first, "insecure"
  after another query in the zone - DANE silently stops after the first message;
- the validator judges signed .org zones "bogus" - `isc.org`, `www.ietf.org` - which
  the resolver answers with AD;
- Cloudflare's compact NODATA (`mail.ietf.org A`, an NSEC-signed "no such type")
  comes back as SERVFAIL.

A resolver that defers on those would hold mail for every Cloudflare-hosted signed
zone and every .org host. They belonged to the DNS side
([DNSConformanceTests](https://github.com/Vanaheimr/DNSConformanceTests)) first, and are
fixed there: [Vanaheimr/Hermod#139](https://github.com/Vanaheimr/Hermod/pull/139) (the
cache keeps signatures), [#140](https://github.com/Vanaheimr/Hermod/pull/140) (a zone
with two key-signing keys), [#141](https://github.com/Vanaheimr/Hermod/pull/141)
(compact denial). The same probe against `8dc9663a` finds every zone above "secure",
and the denials of `mail.ietf.org A` and `_25._tcp.www.isc.org TLSA` validated.

Fixed in [Vanaheimr/Hermod#144](https://github.com/Vanaheimr/Hermod/pull/144):
the address records first (§2.2.2) - insecure ones mean no TLSA lookup and no DANE -
and for a host whose address records are secure, every failed TLSA lookup and every
empty answer without a valid denial defers delivery. More tests for it: the guard
`An_unsigned_host_is_not_asked_for_TLSA_records` (an unsigned host whose TLSA lookup
fails is not held), and for N-2 `A_proven_absence_of_TLSA_records_is_no_DANE` (a signed
zone's NXDOMAIN with its NSEC proof is no DANE).

The guard first modelled the unsigned host as an unsigned A record inside the anchored
zone. That is not an unsigned host but a stripped signature, and since
[#155](https://github.com/Vanaheimr/Hermod/pull/155) (`903c82a6`) Hermod rightly calls it
Bogus: an unsigned answer is Insecure only on a proof that a delegation between the
anchor and the data is unsigned (RFC 4035 §4.3). The host now lies in `plain.dane.test`,
an unsigned child of the signed zone, whose parent answers the DS query with its signed
NSEC - NS set, DS and SOA clear (§5.2). Without that NSEC the guard fails.

### N-2
**Closed** in [Vanaheimr/Hermod#144](https://github.com/Vanaheimr/Hermod/pull/144) (`d0ddcc3f`), with N-1.
**An empty TLSA answer in a signed zone was believed without a proof.** RFC 7672
§2.1.1 and RFC 4035 §5.4: in a signed zone, "no TLSA records" is a fact only with a
validated denial of existence; an empty answer without one is what an attacker who
strips the records produces, and DANE turns into opportunistic TLS. Tests:
`An_empty_answer_without_proof_in_a_signed_zone_defers_delivery`, and the guard
`No_TLSA_records_outside_a_signed_zone_is_no_DANE`. Fixed with N-1: an empty answer
for a host in a signed zone is validated as a denial of existence, and is bogus without
a valid one.

### N-3
**Closed** in [Vanaheimr/Hermod#136](https://github.com/Vanaheimr/Hermod/pull/136) (`3edbccd5`).
**DANE-TA accepted any certificate of the trust anchor**
(`DaneAuthenticator.Matches`): it checks that the anchor is in the chain - or that the
record matches the server certificate itself - and not the name. RFC 7672 §3.2.2:
"With DANE-TA(2), the server certificate MUST contain a name that matches one of the
reference identifiers". With a public CA's intermediate as the anchor - "2 1 1" for
Let's Encrypt is common - any certificate of that CA passes as the destination's.

Fixed: a DANE-TA match counts when the anchor is in the presented chain and the certificate names
the TLSA base domain or, for an MX host, the next-hop domain. Tests (against a zone signed for the
test, trusted through `SmtpOutboundConfig.DnssecTrustAnchors`):
`OutboundClientTests.DANE_TA_refuses_a_certificate_for_another_name`, and the guards
`DANE_TA_accepts_a_certificate_for_the_host`, `DANE_EE_authenticates_the_next_hop`.

### N-4
**Closed** in [Vanaheimr/Hermod#136](https://github.com/Vanaheimr/Hermod/pull/136) (`3edbccd5`).
**Secure but unusable TLSA records made delivery impossible.** A secure RRset of only
PKIX-TA(0) or PKIX-EE(1) records - which SMTP does not use (§3.1.3) - counts as
"DANE active", no record can ever match, and every attempt ends in a TLS failure until
the message is given up. RFC 7672 §2.2: then "Any connection to the MTA MUST be made
via TLS, but authentication is not required."

Fixed: `DaneResult.RequiresTls` beside `IsUsable` - TLS for both, authentication only against
usable records. Tests: `Unusable_TLSA_records_need_TLS_but_no_authentication`, and the guard
`Unusable_TLSA_records_still_need_TLS`.

### N-5
**Closed** in [Vanaheimr/Hermod#149](https://github.com/Vanaheimr/Hermod/pull/149) (`12baa4e6`).
**DANE-TA depended on the platform downloading issuers** (`SMTPOutboundClient`, the
`SslClientAuthenticationOptions` of STARTTLS). The guard
`DANE_TA_accepts_a_certificate_for_the_host` failed now and then on Windows, the first
run after a build: three seconds between connecting and the certificate check, and the
chain the validation callback got lacked the intermediate the server had sent - the
DANE-TA anchor. `SslStream` builds the server's chain with the default policy, which
fetches missing issuers from the certificates' AIA URLs; the test's anchor is an
intermediate whose root nobody has, so Windows went looking for it, and when that times
out the chain comes back without the certificates the server presented. Under DANE the
presented chain is all there is to authenticate against (RFC 7672 §3.1.2). In practice:
a private CA whose AIA URL does not answer from the MTA's network makes every DANE-TA
delivery wait some 15 seconds, and fail. Test:
`OutboundClientTests.DANE_TA_does_not_depend_on_certificate_downloads` - the anchor gets
an AIA URL in TEST-NET-1 (`http://192.0.2.1/`), which makes the wait certain:
17.5 s against the pin.

Fixed: under DANE the client builds the server's chain offline - no downloads, no
revocation check. Measured on the client alone, the handshake with such an anchor took
15.5 s before and 1.3 s after. The suite's test is a guard since: it asserts the outcome
and only warns about the time, because with the scripted server the old code delivered
after the wait, and on some Windows images the server side (SChannel) builds its own
chain and waits as well, which a time bound cannot tell apart. The counter-check is
Hermod's `DANE_TA_does_not_depend_on_certificate_downloads`, where the old code ends in
TempFail ([#151](https://github.com/Vanaheimr/Hermod/pull/151) makes its CAs unique, after
an occasional Windows failure: every anchor was "CN=DANE trust anchor" without key
identifiers, and the chain engine could take one of an earlier test from its cache - the
suite's `TestCertificate.CreateIssuedCertificate` does the same now).

The thirty-seventh round's tests (`OutboundClientTests.DaneNames.cs`) sign the zone
"localhost" with hosts, aliases, TLSA and MX records of their own, and names proven not to
exist; the scripted server records the server name of each TLS handshake. The MX tests set the
port of the MX hosts by reflection, as the O-21 tests do. Covered without a finding: with no
TLSA records at the expanded name of a smart host that is a CNAME, those of its own name apply;
the SNI of a smart host is its name; DANE-EE(3) ignores the expiration date of the certificate
(§3.1.1); after an insecure MX lookup a certificate for the MX host is accepted, and after a
secure one a certificate for the next-hop domain.

The DANE-TA tests failed now and then on Windows - `DANE_TA_accepts_a_certificate_for_the_host`
and `DANE_TA_does_not_depend_on_certificate_downloads` among them, and with this round's more
of them in half the runs: the client's chain lacked the anchor the server was given. SChannel sends
the chain it builds from the certificate stores, not the one it is given, and the issuers the
certificate context had just put into the intermediate CA store were not always found there
yet. The scripted server now waits until Windows builds the chain with them before the
handshake (`SmtpWire.UpgradeToTlsAsServerAsync`). Of the nine DANE-TA tests, six runs in a
row since failed only the two of this round's findings; of six runs before, three failed
guards as well, up to four of them.

The thirty-eighth round's tests (`OutboundClientTests.DaneChain.cs`) issue the certificates
themselves: a root never sent, the anchor under it - an intermediate without a path length
constraint -, and what is issued under the anchor, through the smart host smtp.localhost of
the signed zone. Covered without a finding: a path through an authority under the anchor is
accepted, and a certificate of another authority is refused with the anchor sent along; a
wildcard DNS-ID for the first label is accepted (§3.2.3: "SMTP clients MUST support
wildcards that match the first label"), one that is part of a label refused; the common name
does not count next to a DNS-ID, and counts without one - with no subject alternative name or
an IP address only; and an insecure MX lookup delays nothing (§2.2.1).

### N-7
**Closed** in [Vanaheimr/Hermod#370](https://github.com/Vanaheimr/Hermod/pull/370) (`b41e6dbe`). **A smart host that is a CNAME was looked up for TLSA records under its own name
only** (`DaneResolver.cs:93`, `SMTPOutboundClient.cs:481`, `:730`). RFC 7672 §2.2.2, of a
next hop "configured by the sending MTA administrator" ("Unlike administrator-specified
relays, MTAs are not required to support CNAME expansion of next-hop names found via MX
lookups"): "Secure CNAME: The input domain is a CNAME alias,
and the ultimate network address RRset is "secure" ... Two candidate TLSA base domains are
tried: the fully CNAME-expanded initial name and, failing that, the initial name itself";
§3.2.2: "the SMTP client MUST employ the TLSA base domain as the primary reference identifier";
§8.1: "the SMTP client MUST send the TLS SNI extension containing the TLSA base domain". The
resolver validates the CNAME and the address record it leads to, and then asks for the TLSA
records of the unexpanded name alone. A DANE-EE record of another certificate at the expanded
name, the unexpanded one proven to have none: the message went, over opportunistic TLS - the
authentication the smart host's TLSA records ask for was passed over. A DANE-EE record of the
server's certificate, or a DANE-TA record and a certificate for the expanded name, at the
expanded name alone: deferred, for want of a proof that the unexpanded name has none. And the
SNI was the unexpanded name. Test: `A_TLSA_record_at_the_expanded_name_of_a_smart_host_that_is_a_CNAME_is_not_passed_over`,
`A_smart_host_that_is_a_CNAME_is_authenticated_by_the_TLSA_records_of_its_expanded_name` -
DANE-EE and DANE-TA -, `The_SNI_of_a_smart_host_that_is_a_CNAME_is_its_TLSA_base_domain`;
guards: `Without_TLSA_records_at_the_expanded_name_those_of_the_smart_hosts_own_name_apply`,
`The_SNI_of_a_smart_host_is_its_name`.

Fixed: for a smart host the resolver follows the CNAME chain of the address answer, secure as
it has to be before any TLSA lookup, to the name its address records are at, and asks for the
TLSA records there first; the smart host's own name is asked only when the expanded name has
no secure TLSA records, and a lookup there that fails or does not validate defers. The name the
records are of is the TLSA base domain: sent in SNI where DANE authenticates the server, and the
primary reference identifier of a DANE-TA name check, the smart host's own name the second.
MX hosts are not expanded.

### N-6
**Closed** in [Vanaheimr/Hermod#370](https://github.com/Vanaheimr/Hermod/pull/370) (`b41e6dbe`). **After an MX lookup that was not secure, the next-hop domain still counted as a
reference identifier of a DANE-TA name check** (`SMTPOutboundClient.cs:518`). RFC 7672 §3.2.2:
"If the TLSA base domain was obtained indirectly via a "secure" MX lookup ... then the original
next-hop domain used in the MX lookup MUST be included as a second reference identifier ...
When the client MTA is employing DANE TLS security despite "insecure" MX redirection, the MX
hostname is the only reference identifier." The reference identifiers of an MX host are the
host and the next-hop domain, whatever the MX lookup was: the MX records of outbound.test,
unsigned, name mx.localhost in a signed zone, whose DANE-TA record is the authority of a
certificate for outbound.test - and the message went. An MX record nobody vouches for may have
been put there by whoever answers the query; that the host's certificate names the domain the
record was asked for is no evidence the record was the domain's. Test:
`After_an_insecure_MX_lookup_the_next_hop_domain_is_no_reference_identifier`; guards:
`After_an_insecure_MX_lookup_a_certificate_for_the_MX_host_is_accepted`,
`After_a_secure_MX_lookup_a_certificate_for_the_next_hop_domain_is_accepted`.

Fixed: the MX answer is validated once when DANE is on, and the next-hop domain is a reference
identifier only after a secure MX lookup - or without MX records, where the host is the domain.

### N-8
**Closed** in [Vanaheimr/Hermod#371](https://github.com/Vanaheimr/Hermod/pull/371) (`5898fe30`). **DANE-TA took the anchor's place in the chain for a certification path**
(`DaneAuthenticator.cs:75` to `:77`). RFC 6698 §2.1.1, certificate usage 2: "The target
certificate MUST pass PKIX certification path validation, with any certificate matching the
TLSA record considered to be a trust anchor for this certification path validation"; RFC 5280
§6.1.3 (a): "(1) The signature on the certificate can be verified ... (2) The certificate
validity period includes the current time"; §6.1.4 (k): "verify that the certificate is a CA
certificate". The certificate matches a DANE-TA record when the chain the platform built from
what the server sent has an element that matches the record - whatever the platform found
wrong with the chain, as the chain policy under DANE builds it offline and nothing reads its
status. A certificate that names the anchor as its issuer, with the anchor's key identifier,
signed with another key, the anchor sent along: the message went, "DANE-authenticated". The
anchor is no secret - it is what the server sends -, so whoever can answer in the server's
place can do so with a certificate of their own for its name. And a certificate issued by an
end entity of the anchor's, its basic constraints cA FALSE, and an expired certificate of the
anchor's - RFC 7672 §3.1.1 sets the expiration date aside for DANE-EE(3) alone: delivered as
well. On Windows and on Linux alike. Test: `DANE_TA_refuses_a_certificate_the_anchor_did_not_sign`,
`DANE_TA_refuses_a_path_through_a_certificate_that_is_no_authority`,
`DANE_TA_refuses_an_expired_certificate`; guards:
`DANE_TA_accepts_a_path_through_an_authority_under_the_anchor`,
`DANE_TA_refuses_a_certificate_of_another_authority_with_the_anchor_sent_along`.

Fixed: for each certificate that matches the DANE-TA record the path is built anew - from the
certificates of the platform's chain and those the server sent along, with that certificate as
the only trust, no downloads, no revocation - and taken when every certificate below the anchor
is free of errors. An anchor that is not self-signed is no root to the platform, which reports
the chain as partial; so the path is judged element by element, the anchor and what is above
it no part of it (RFC 5280 §6.1).

### N-9
**Closed** in [Vanaheimr/Hermod#371](https://github.com/Vanaheimr/Hermod/pull/371) (`5898fe30`). **An MX answer that did not validate was used as any other**
(`SMTPOutboundClient.cs:202` to `:225`, `:318`). RFC 7672 §2.1.2: "When a DNS lookup failure
(an error, "bogus", or "indeterminate", as defined above) prevents an SMTP client from
determining which SMTP server or servers it should connect to, message delivery MUST be
delayed. This naturally includes, for example, the case when a "bogus" or "indeterminate"
response is encountered during MX resolution." The MX answer is validated for the reference
identifiers of DANE (N-6) and for REQUIRETLS, and with DANE on a "bogus" one counts as not
secure, not as a failure: the MX record of next.localhost, in the signed zone, with the
signature of another MX record of the domain - and the message went to the host it named, over
opportunistic TLS. A bogus answer is the one an attacker who changes the records produces.
Test: `A_bogus_MX_lookup_delays_delivery`; guard: `An_insecure_MX_lookup_does_not_delay_delivery`.

Fixed: with DANE on, an MX answer that validates as "bogus" or "indeterminate" queues the
message (451 4.4.3) - except for a message with "TLS-Required: No", which sets DANE aside
(RFC 8689 §3).

### N-10
**Closed** in [Vanaheimr/Hermod#372](https://github.com/Vanaheimr/Hermod/pull/372) (`b8140b3c`). **With DANE on, an IPv6 address literal was looked up for TLSA records**
(`SMTPOutboundClient.cs:516`, as M-8: the brackets trimmed, "IPv6:2001:db8::1" is no address).
RFC 7672 §2.2: "When the original next-hop destination is an address literal rather than a DNS
domain, DANE TLS does not apply. Delivery proceeds using any relevant security policy
configured by the MTA administrator." The TLSA lookup of "[ipv6:::1]" fails - it is no domain
name -, and a lookup that fails delays the message (§2.1.2): you@[IPv6:::1] got 450 4.7.5 at
every attempt, until it bounced. An IPv4 literal is passed over, as it should be. Test:
`With_DANE_on_an_address_literal_is_delivered_to`, the IPv6 case; the IPv4 case is a guard.

Fixed: no host in brackets, and no address, is looked up for TLSA records; DANE does not apply
to it, and delivery goes on under the TLS policy of the relay.

### N-11
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Every usable record counts** (`SMTPOutboundClient.cs:630`). A SHOULD - RFC 7671 §9: "Clients SHOULD
use digest algorithm agility when processing the peer's DANE TLSA records", and "the client SHOULD process only
any usable records with a matching type of Full(0) and the usable records whose digest algorithm is considered
by the client to be the strongest among usable records with the given usage and selector"; RFC 7672 §5 has SMTP
comply with that section. Test: `The_weaker_digest_of_a_usage_and_selector_does_not_authenticate`, three cases.
Guards: `The_strongest_digest_of_each_usage_and_selector_authenticates`, and a malformed SHA-512 record, which
puts none aside.

Fixed: `DaneResult.RecordsToMatch` keeps the full records, and of the others the strongest digest for each usage
and selector.

### N-12
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The data of a record is not looked at** (`DaneResult.cs:76`). RFC 6698 §4.1: "If the comparison data
for a certificate is malformed, the certificate association MUST be considered unusable." With unusable records
alone, mail goes over TLS without authentication (RFC 7672 §2.2); here it is deferred until it expires, since no
certificate has such a digest. Test: `With_malformed_TLSA_records_alone_mail_goes_over_TLS`, six cases. Guards:
`With_malformed_TLSA_records_mail_still_needs_TLS`, `A_malformed_TLSA_record_does_not_set_the_others_aside`.

Fixed: a record whose data cannot be what it says - a digest of another length, no certificate or key - is
unusable.

### N-13
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The path under the anchor is built without a purpose** (`DaneAuthenticator.cs:138`). RFC 5280
§4.2.1.12: "If the extension is present, then the certificate MUST only be used for one of the purposes
indicated." The errors of the platform, which does look at it, are set aside for DANE. An authority that gives
its users client certificates with names in the domain, and is the anchor of the mail server as well, makes each
of them a mail server. Test: `DANE_TA_refuses_a_certificate_for_another_purpose`, two cases. Guard:
`DANE_TA_accepts_a_certificate_that_is_not_restricted`, two cases.

Fixed: a certificate with an extended key usage that names neither serverAuth nor anyExtendedKeyUsage does not
authenticate the host.

### N-14
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**Only the certificates the server sent are compared with the record** (`DaneAuthenticator.cs:123`).
RFC 7671 §5.2.2 of "DANE-TA(2) Cert(0) Full(0)": "This is also the only type of DANE-TA(2) record for which the
client MUST be able to verify the server's certificate chain even if the TA certificate appears only in DNS and
is absent from the TLS handshake server certificate message"; §5.2.3 has the same RECOMMENDED for SPKI(1)
Full(0). The message waits and is given up in the end. Rare: RFC 7672 §3.1.2 advises against such records.
Tests: `DANE_TA_takes_the_trust_anchor_from_the_record`,
`DANE_TA_takes_the_key_of_the_trust_anchor_from_the_record`. Guard:
`DANE_TA_with_the_anchor_in_the_DNS_refuses`.

Fixed: when no certificate of the handshake matches, the one in the record is the anchor; of an SPKI(1) Full(0)
record its key is, for the topmost certificate the server sent.

### N-15
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The address records decide, and the CNAME is not asked for** (`DaneResolver.cs:170`). RFC 7672
§2.2.2, of an "Insecure CNAME": "If the initial CNAME response is also "insecure", DANE TLS does not apply.
Otherwise, this case is treated just like the non-CNAME case above, where a search is performed for a TLSA
record with the original input domain as the candidate TLSA base domain"; §2.1.3: "the SMTP client will need to
perform an additional CNAME query in order to determine whether or not the DNS zone in which the alias is
published is DNSSEC signed". The message goes to a server whose certificate is not the published one, in
cleartext where it offers no TLS. The test has a smart host; an MX host in a "secure" MX RRset takes the same
way (§2.2.1: "the SMTP client MUST treat each MX hostname as described in Section 2.2.2") - read, no test. Test:
`A_TLSA_record_at_an_alias_of_an_unsigned_host_is_not_passed_over`. Guard:
`An_alias_of_an_unsigned_host_is_delivered_to`.

Fixed: when the addresses are not "secure" and the host is an alias, the CNAME is asked for and validated, and the
TLSA records are those at the alias. One that is "bogus" is no delivery.

---

## Message authentication on inbound mail

RFC 7208, RFC 6376, RFC 7489 and RFC 8601 as `SMTPSession` and `DNSVerifier` apply them
to mail from other servers (`MessageAuthenticationTests`). The messages are signed by
the suite's own DKIM signer (`TestDkimKey`), which `DkimToolingTests` checks against the
suite's own verifier. Covered without a finding: two From: fields or two addresses in
one do not pass DMARC on either; forwarded mail with the author's aligned signature
passes DMARC despite an SPF fail, and with only a foreign one does not; DMARC passes on
the author's signature behind a mail service's; a null sender is not exempt from DMARC.
`BlocklistTests` (RFC 5782): the reversed octets and nibbles, a listed client refused
with 5.7.1 at RCPT and still reaching the postmaster; any A record in 127.0.0.0/8 lists the
client - a value of the list's own, a bit mask, two sublists -, a TXT record alone does not,
and a client the list does not name is served. The listed client is 127.0.0.9, not
127.0.0.1, which no list may name (RFC 5782 §5); S-60 and S-61 are entered under the server.

### V-1
**Closed** in [Vanaheimr/Hermod#258](https://github.com/Vanaheimr/Hermod/pull/258) (`4053085f`).
**A DKIM key record without a version tag was not found**
(`DNSVerifier.cs:612`, `GetTxtRecordAsync(dkimDomain, "v=DKIM1", ct)`, and `:946`,
`txt.Text.StartsWith(prefix, ...)`): a key record is taken only when it begins with
"v=DKIM1", so "k=rsa; p=..." is "No DKIM record found", and the signature fails. RFC 6376
§3.6.1: "v= Version of the DKIM key record (plain-text; RECOMMENDED, default is
"DKIM1")". A domain whose record leaves the tag out has every signature fail - and with
p=reject, its mail refused. Test: `A_key_record_without_a_version_tag_verifies`.

Fixed: a TXT record that does not begin with v=, or whose v= is "DKIM1" exactly, is a key
record; one with another version is discarded, as §3.6.1 says - the prefix match had also
taken "v=DKIM1.0", which it must not. Of several, the first with a p= tag. The ARC
validator, which reads the same records, uses the same lookup.

### V-2
**Closed** in [Vanaheimr/Hermod#259](https://github.com/Vanaheimr/Hermod/pull/259) (`1cd85617`).
**The SPF result of a null sender did not name the identity checked**
(`SMTPSession.cs:1516`, `var mailFrom = String.IsNullOrEmpty(_mailFrom) ? "<>" : _mailFrom;`,
and `:1530`): since the security review a null reverse-path is checked on the HELO
identity, as RFC 7208 §2.4 says - "When the reverse-path is null, this document defines
the "MAIL FROM" identity to be the mailbox composed of the local-part "postmaster" and
the "HELO" identity" - but the header says `spf=pass smtp.mailfrom=<>`. RFC 8601 §2.7.2:
"For SPF, the ptype used is "smtp", and the property is either "mailfrom" or "helo",
since those values are the ones SPF can evaluate". Either `smtp.helo=` the HELO name or
`smtp.mailfrom=postmaster@` it says what passed; `<>` says nothing a filter can align.
Test: `The_SPF_result_of_a_null_sender_names_the_HELO_identity`.

Fixed: a null reverse-path, or one without a domain, reports `smtp.helo=` the HELO name;
a HELO that is an address literal gave SPF no domain, and its `spf=none` names no
identity. A reverse-path with a domain still says `smtp.mailfrom=` it.

### V-3
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`1c051d7e`).
**rsa-sha1 signatures verified** (`DNSVerifications/DNSVerifier.cs:629` and `:672`,
`algorithm.Contains("sha256") ? ... SHA256 : ... SHA1`; the same in `Arc/ArcValidator.cs:127`
and `:157`): an a= that does not say sha256 is verified with SHA-1, whatever it says. RFC
8301 §3.1: "rsa-sha1 MUST NOT be used for signing or verifying", and signatures with it
"have permanently failed evaluation". ARC imports the methods of RFC 6376 (RFC 8617 §5.2).
A SHA-1 signature is a forgery target; DMARC passes on it. Tests:
`A_signature_with_rsa_sha1_does_not_pass`, `A_chain_sealed_with_rsa_sha1_fails`.

Fixed: DKIM accepts rsa-sha256 and ed25519-sha256, ARC rsa-sha256; any other a= fails.
No Hermod signer writes rsa-sha1.

### V-4
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`b76deeb0`).
**A signature whose b= tag came first never verified**
(`DNSVerifications/DkimCanonicalization.cs:234` and `:252`): the b= value is removed with
`(^|;)(\s*b\s*=)[^;]*` - run on the whole field, `DKIM-Signature: b=...`, where `^` is
the start of the field name, not of the value. A b= right after the colon is neither, so
its value stays in what is hashed, and the signature cannot match. RFC 6376 §3.2: tags
come in any order; §3.7: the signature is computed "with the value of the "b=" tag
(including all surrounding whitespace) deleted". DKIM, the AMS and the AS alike. Tests:
`A_signature_whose_b_tag_comes_first_verifies`, `A_chain_whose_signatures_come_first_passes`
- the suite's verifiers take both (`DkimToolingTests`, `ArcToolingTests`).

Fixed: the b= value is removed from the field's value, wherever the tag stands (RFC 6376
§3.7) - in DKIM, the AMS and the AS.

The eighth round's SPF tests (`SpfEvaluationTests`) call `DNSVerifier.CheckSpfAsync` - the
evaluation the server applies to the MAIL FROM and HELO identities - against the test's
DNS; its DKIM tests (`DkimVerifierTests`) call `DNSVerifier.VerifyDkimAsync`, and
`VerifyAsync` for DMARC, with signatures of the suite's own signer that are valid over what
they say. Covered without a finding: NXDOMAIN in a mechanism's lookup counts as no records;
unknown modifiers are ignored; ten MX names and two void lookups are within the limits; an mx
term for a domain with a null MX (RFC 7505) does not match and is no error; a
reverse name whose addresses are not the client's is not validated; a key of 1024 bits, an
i= in a subdomain of d=, and key records with h=sha1:sha256, s=email, s=* or t=s for an i= of
d= itself verify.

### V-5
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **A DNS error was taken for no record or no match**
(`DNSVerifications/DNSVerifier.cs:976` to `:1000`, `:403` to `:427`, `:1057` to `:1078`):
the lookups of the record, of the addresses for a, mx and exists, and of the MX names for
mx catch every error and go on as if there were no record, no address or no MX name. A
SERVFAIL or a timeout of the SPF record gives `none`; of an a:, mx or exists: lookup no
match - `fail` under `-all`; of an include: target's record `permerror`. RFC 7208 §4.4:
"If the DNS lookup returns a server failure (RCODE 2) or some other error (RCODE other
than 0 or 3), or if the lookup times out, then check_host() terminates immediately with
the result "temperror""; §5: for a mechanism's lookups "the mechanism stops and the
topmost check_host() returns "temperror"". A moment of trouble at the sender's DNS fails
its mail: DMARC fails where DKIM does not pass, and a receiver that refuses on `fail`
refuses it - where `temperror` would have it tried again. Tests:
`A_DNS_error_is_a_temporary_error`, six cases; `A_name_that_does_not_exist_is_no_error` is
the guard.

Fixed: every query of check_host() goes through one lookup that ends it with `temperror`
on an RCODE other than 0 or 3 or a timeout - also from inside an include: or a redirect=,
whose result is the topmost (§5.2); NXDOMAIN is no records.

### V-6
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **`v=spf10` was an SPF record, and of two SPF records the first counted**
(`:990`, `txt.Text.StartsWith(prefix)`, the first that does): RFC 7208 §4.5: "discard
records that do not begin with a version section of exactly "v=spf1". Note that the
version section is terminated by either an SP character or the end of the record. As an
example, a record with a version section of "v=spf10" does not match and is discarded";
"If the resultant record set includes more than one record, check_host() produces the
"permerror" result." Test: `Only_one_record_of_exactly_v_spf1_is_evaluated`, three cases
and a guard (an SPF record among other TXT records).

Fixed: only TXT records whose version section is exactly `v=spf1`, followed by a space or
nothing, are SPF records; two of them are `permerror`.

### V-7
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **The record was evaluated up to the term that matched, not checked first**
(`:212` to `:325`): the terms are read one at a time and the first that matches returns;
what follows it is never looked at, and an address or prefix length the parser cannot use
is a term that does not match. So `v=spf1 +all frobnicate:example.test` passes, and so
does `ip4:192.0.2.1/33` behind the term that matches, or `ip4:192.0.2` before it. RFC 7208
§4.6: "The syntax of the record is validated first, and if there are any syntax errors
anywhere in the record, check_host() returns immediately with the result "permerror",
without further interpretation or evaluation"; §5.6: `ip4-network = qnum "." qnum "." qnum
"." qnum`, `ip4-cidr-length = "/" ("0" / %x31-39 0*1DIGIT) ; value range 0-32`. Test:
`A_syntax_error_anywhere_is_a_permanent_error`, three cases;
`An_unknown_modifier_is_no_syntax_error` is the guard.

Fixed: the whole record is checked against the ABNF of §12 - mechanisms and their
arguments, IPv4 addresses, prefix lengths, domain-specs and their macros - before it is
evaluated, and so is every record an include: or redirect= names.

### V-8
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **redirect= or exp= twice** (`:223`): of two redirect= the last is followed,
a second exp= is not noticed. RFC 7208 §6: "These two modifiers MUST NOT appear in a
record more than once each. If they do, then check_host() exits with a result of
"permerror"." Test: `A_modifier_given_twice_is_a_permanent_error`, two cases.

Fixed: part of the syntax check: redirect= and exp= at most once each.

### V-9
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **`ptr` never matched** (`:312` to `:318`): the mechanism counts against the
limit of ten and is skipped. RFC 7208 §5.5 says it "SHOULD NOT be published", and: "It is,
however, still in use as part of the SPF protocol, so compliant check_host()
implementations MUST support it." A domain that still names its servers by their reverse
names - `v=spf1 ptr -all` - gets `fail` for all its mail. Test:
`The_ptr_mechanism_matches_a_validated_name`, two cases (ptr, ptr:domain);
`The_ptr_mechanism_does_not_match_a_name_that_is_not_validated` is the guard.

Fixed: the client's reverse names whose addresses include its own are validated, the first
ten; ptr matches one that is the target or within it. A DNS error of the PTR lookup is no
match, one of an address lookup skips that name (§5.5).

### V-10
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **`mx` with more than ten MX names took the first ten** (`:397`,
`mxHosts.Take(10)`): RFC 7208 §4.6.4: "the evaluation of each "MX" record MUST NOT result
in querying more than 10 address records -- either "A" or "AAAA" resource records. If this
limit is exceeded, the "mx" mechanism MUST produce a "permerror" result." Test:
`An_mx_mechanism_with_more_than_ten_names_is_a_permanent_error`; ten names is the guard.

Fixed: more than ten MX names are `permerror`.

### V-11
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **No limit on void lookups** (`:376` to `:427`): RFC 7208 §4.6.4: "SPF
implementations SHOULD limit "void lookups" to two. ... Exceeding the limit produces a
"permerror" result" - the limit that keeps a record full of names that do not exist from
turning each check into lookups at someone else's DNS (§11.1). Test:
`A_third_void_lookup_is_a_permanent_error`; `Two_void_lookups_are_within_the_limit` is the
guard.

Fixed: A third term whose lookup returns no records or NXDOMAIN is `permerror`.

### V-12
**Closed** in [Vanaheimr/Hermod#277](https://github.com/Vanaheimr/Hermod/pull/277)
(`d0c354a6`). **A client on an IPv4-mapped address matched no `ip4` or `a`** (`:244`,
`:382`): the mechanisms compare address families, and ::ffff:192.0.2.25 is an IPv6
address. RFC 7208 §5: "SPF implementations on IPv6 servers need to handle both "AAAA" and
"A" records, for clients on IPv4-mapped IPv6 addresses [RFC4291]." The server's listeners
are not dual-mode, so its own sessions see IPv4 clients as IPv4; `CheckSpfAsync` and
`VerifyAsync` take the address they are given - the blocklist check maps it back
(`DNSVerifications/DNSVerifier.Blocklists.cs:54`), SPF does not. Test:
`A_client_on_an_IPv4_mapped_address_is_matched_as_IPv4`, two cases;
`A_client_on_its_IPv4_address_is_matched` is the guard.

Fixed: an IPv4-mapped client is evaluated as its IPv4 address; a and mx fetch A or AAAA as
the client's family asks, exists A (§5.7).

### V-13
**Closed** in [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279)
(`8bc62f93`). **A signature that did not sign From verified** (`:612` to `:656`): the h=
list is hashed as it stands. RFC 6376 §6.1.1: "If the "h=" tag does not include the From
header field, the Verifier MUST ignore the DKIM-Signature header field and return PERMFAIL
(From field not signed)." Such a signature holds whatever the From says - one can be put
in after signing - and DMARC passes on it when its d= is aligned with the From written
there: a message signed by a domain, with h= leaving out From, can be sent again as from
anyone at that domain. Tests: `A_signature_that_does_not_sign_From_does_not_verify`,
`A_signature_that_does_not_sign_From_does_not_pass_DMARC`.

Fixed: A signature whose h= does not name From fails.

### V-14
**Closed** in [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279)
(`8bc62f93`). **Signatures with RSA keys of fewer than 1024 bits verified** (`:684`): the
key is imported and used whatever its size. RFC 8301 §3.2: "Verifiers MUST NOT consider
signatures using RSA keys of less than 1024 bits as valid signatures" - such signatures
"have permanently failed evaluation". A 512-bit key is factored in hours on rented
machines; whoever has done so signs as the domain, and DMARC passes. Test:
`A_signature_with_a_key_of_512_bits_does_not_verify`;
`A_signature_with_a_key_of_1024_bits_verifies` is the guard.

Fixed: an RSA key of fewer than 1024 bits fails the signature.

### V-15
**Closed** in [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279)
(`8bc62f93`). **A signature without v= or a=, or with v=2, verified** (`:612` to `:623`):
of the tags RFC 6376 §3.5 requires, d=, s=, b= and bh= are required; a missing a= is taken
for rsa-sha256, and v= is not read. §6.1.1: "If any tag listed as "required" in Section
3.5 is omitted from the DKIM-Signature header field, the Verifier MUST ignore the
DKIM-Signature header field and return PERMFAIL"; "Verifiers MUST return PERMFAIL
(incompatible version) when presented a DKIM-Signature header field with a "v=" tag that
is inconsistent with this specification"; §3.5, v=: "It MUST have the value "1" for
implementations compliant with this version of DKIM." Test:
`A_signature_without_a_required_tag_or_of_another_version_does_not_verify`, three cases.

Fixed: v=, a=, b=, bh=, d=, h= and s= are required, and v= is "1".

### V-16
**Closed** in [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279)
(`8bc62f93`). **A signature whose i= was outside its d= verified** (`:612` to `:684`; i=
is read only for the failure report): RFC 6376 §6.1.1: "Verifiers MUST confirm that the
domain specified in the "d=" tag is the same as or a parent domain of the domain part of
the "i=" tag. If not, the DKIM-Signature header field MUST be ignored". A signature of
author.test that names news@evil.test as the agent it signed for is taken. Test:
`A_signature_whose_i_is_outside_its_d_does_not_verify`;
`A_signature_whose_i_is_a_subdomain_of_its_d_verifies` is the guard.

Fixed: i=, by default `@d`, has to be d= or within it.

### V-17
**Closed** in [Vanaheimr/Hermod#279](https://github.com/Vanaheimr/Hermod/pull/279)
(`8bc62f93`). **The key record's h=, s=, t=s and k= were not applied** (`:636` to `:684`):
of the record, p= is read, and k= only to tell Ed25519 from the rest. A key limited to
SHA-1 (`h=sha1`) verifies rsa-sha256 signatures, a key for another service (`s=other`)
mail, a key with `t=s` signatures whose i= is a subdomain of d=, and a key of another type
(`k=dsa`) is used as an RSA key. RFC 6376 §6.1.2: "If the "h=" tag exists in the
public-key record and the hash algorithm implied by the "a=" tag in the DKIM-Signature
header field is not included in the contents of the "h=" tag, the Verifier MUST ignore the
key record"; "If the public-key data is not suitable for use with the algorithm and key
types defined by the "a=" and "k=" tags in the DKIM-Signature header field, the Verifier
MUST immediately return PERMFAIL (inappropriate key algorithm)"; §3.6.1, s=: "Verifiers
for a given service type MUST ignore this record if the appropriate type is not listed";
t=s: "the "i=" domain MUST NOT be a subdomain of "d="". Test:
`The_tags_of_the_key_record_are_applied`, four cases, and four guards (h=sha1:sha256,
s=email, s=*, t=s with an i= of d=).

Fixed: k= is rsa or ed25519; h=, where given, lists sha256; s=, where given, lists * or
email; t=s takes an i= of d= itself only.

The ninth round's DMARC tests (`DmarcPolicyTests`) call `DNSVerifier.VerifyAsync` with
unsigned mail from author.test through a client no SPF record names. Covered without a
finding: such mail fails under p=reject; an aligned signature passes whatever SPF says; a
From domain without a record falls back to its Organizational Domain's, and its sp=; a
record among other TXT records, or without a space after ";", is applied; a record with an
invalid p= but a valid rua is p=none.

### V-18
**Closed** in [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282)
(`0ebac1f6`). **A temporary error of SPF failed DMARC and applied the policy**
(`DNSVerifications/DNSVerifier.cs:1300`: pass is SPF or DKIM aligned, everything else
fail): SPF "temperror" - now that SPF has one (V-5) - and no signature that passes give
`dmarc=fail`, and p=reject rejects. RFC 7489 §6.6.2: "If neither passes and one or both of
them fail due to a temporary error, the Receiver evaluating the message is unable to
conclude that the DMARC mechanism had a permanent failure; they therefore cannot apply the
advertised DMARC policy." A moment of DNS trouble at the sender's domain bounces its mail
for good. Test: `A_temporary_error_of_SPF_does_not_apply_the_policy`;
`A_temporary_error_of_SPF_beside_an_aligned_signature_passes` is the guard.

Fixed: a message neither check passed, whose aligned SPF check or aligned signature ended
in a temporary error, is DMARC `temperror` with the disposition none; a temporary error of
an unaligned check changes nothing.

### V-19
**Closed** in [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282)
(`0ebac1f6`). **A DNS error at the From domain's record fell back to the Organizational
Domain** (`:1269` to `:1278`, `GetTxtRecordAsync` `:1465` to `:1490`: an error is no
record): a SERVFAIL for _dmarc.news.author.test, and the record of author.test is applied
in its place. RFC 7489 §6.6.3 asks the Organizational Domain "If the set is now empty" -
the From domain said it has no record - and sets "any indication that there is no such
record" apart from "a transient DNS error", whose handling "is left to the discretion of
the Mail Receiver": fail open, or 4yx. Another domain's policy, which may be laxer or
stricter than the one that could not be read, is neither. Test:
`A_DNS_error_at_the_From_domain_does_not_fall_back_to_the_organizational_domain`;
`A_From_domain_without_a_record_falls_back_to_the_organizational_domain` is the guard.

Fixed: a DMARC lookup that fails - an RCODE other than 0 or 3, a timeout - ends policy
discovery as `temperror`, at the From domain as at the Organizational Domain; NXDOMAIN and
an answer without a record still fall back.

### V-20
**Closed** in [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282)
(`0ebac1f6`). **Of two DMARC records the first was applied** (`:1479`, the first record
that starts with "v=DMARC1"): RFC 7489 §6.6.3: "If the remaining set contains multiple
records or no records, policy discovery terminates and DMARC processing is not applied to
this message." Test: `Only_one_record_of_version_DMARC1_is_applied`, one case, and a guard
(one record among other TXT records).

Fixed: two records end policy discovery, at the From domain without asking the
Organizational Domain.

### V-21
**Closed** in [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282)
(`0ebac1f6`). **The version was not matched exactly** (`:1479`, `StartsWith("v=DMARC1",
OrdinalIgnoreCase)`): "v=dmarc1" and "v=DMARC1x" are DMARC records, "v = DMARC1" is none.
RFC 7489 §6.3, v: "It MUST have the value of "DMARC1". The value of this tag MUST match
precisely; if it does not or it is absent, the entire retrieved record MUST be ignored";
§6.4: `dmarc-version = "v" *WSP "=" *WSP %x44 %x4d %x41 %x52 %x43 %x31` - white space
around "=" is allowed, and the value is in upper case. Test:
`Only_one_record_of_version_DMARC1_is_applied`, three cases, and a guard (no space after
";").

Fixed: `IsDmarcRecord` has the ABNF of §6.4: "v", white space, "=", white space, "DMARC1"
as it is written, then the separator or the end.

### V-22
**Closed** in [Vanaheimr/Hermod#282](https://github.com/Vanaheimr/Hermod/pull/282)
(`0ebac1f6`). **A record without a valid p=, or with an invalid sp=, and without rua was
applied** (`:1439`, `:1440`: a missing p= is "none", any other value taken as it is):
"v=DMARC1; sp=reject" and "v=DMARC1; p=bogus" give `dmarc=fail`, "v=DMARC1; p=reject;
sp=bogus" rejects. RFC 7489 §6.6.3: "If a retrieved policy record does not contain a valid
"p" tag, or contains an "sp" tag that is not valid, then: 1. if a "rua" tag is present and
contains at least one syntactically valid reporting URI, the Mail Receiver SHOULD act as
if a record containing a valid "v" tag and "p=none" was retrieved, and continue
processing; 2. otherwise, the Mail Receiver applies no DMARC processing to this message."
Test: `A_record_without_a_valid_policy_and_without_rua_is_not_applied`, three cases;
`A_record_without_a_valid_policy_but_with_rua_is_p_none` is the guard.

Fixed: such a record is p=none when its rua has a syntactically valid URI, and is not
applied without one.

### V-23
**Closed** in [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295)
(`d03d2fd3`). **A sender domain in U-labels was looked up in U-labels**
(`DNSVerifier.cs:191`, `LookupSpfRecordAsync`, `:606`, with the domain of MAIL FROM as it
is; the macros of §7 likewise): "MAIL FROM:<news@bücher.test> SMTPUTF8" has its record
asked for at "bücher.test", where there is none, and SPF is "none". RFC 8616 §4: "An IDN
in MAIL FROM can be either U-labels or A-labels. All U-labels MUST be converted to
A-labels before being used for an SPF validation. This includes both the labels in the
name used for the original DNS lookup, described in Section 3 of [RFC7208], and those
used in the macro expansion of domain-spec, described in Section 7." A domain that
publishes "v=spf1 -all" - the record of a domain that sends no mail - has it ignored for
every message whose envelope writes it in U-labels: the forger only has to. Tests:
`SPF_of_a_sender_domain_in_U_labels_is_the_record_of_its_A_labels`,
`SPF_fail_of_a_sender_domain_in_U_labels_is_not_lost`,
`The_macro_of_a_sender_domain_in_U_labels_expands_to_A_labels`;
`SPF_of_a_sender_domain_in_A_labels_passes` is the guard.

Fixed: `VerifySpfAsync` converts the domain, the HELO name and the domain of MAIL FROM to
A-labels before check_host() begins, so the macros expand to A-labels too.

### V-24
**Closed** in [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295)
(`d03d2fd3`). **A signature with d= in U-labels was checked against a key looked up under
a mis-decoded name** (`DNSVerifier.cs:1086`, `:1600`): the key of "d=sig.bücher.test;
s=test" is asked for at "test._domainkey.sig.bã¼cher.test" - the header read as Latin-1,
the UTF-8 of "ü" as two characters - and the signature fails. RFC 8616 §5: in
internationalized header fields "IDNs SHOULD be represented as U-labels" in d=, i= and
s=; §3: "When a domain name found in a mail header field includes U-labels, those labels
are translated to A-labels before being looked up in the DNS". The signature of an EAI
message, signed as RFC 8616 recommends, never passes - and under the author's p=reject
the message is refused. Test:
`A_signature_with_d_in_U_labels_is_verified_with_the_key_of_its_A_labels`;
`A_signature_with_d_in_A_labels_on_an_internationalized_message_passes` is the guard.

Fixed: the tags of DKIM-Signature are decoded as the UTF-8 they are, the key is looked up
at the A-labels of selector._domainkey.d, and i= is compared with d= in A-labels,
whichever form either is written in.

### V-25
**Closed** in [Vanaheimr/Hermod#295](https://github.com/Vanaheimr/Hermod/pull/295)
(`d03d2fd3`). **The policy of an author domain in U-labels was looked up in U-labels**
(`DNSVerifier.cs:1272`, "_dmarc." and the From domain as it is): the record at
"_dmarc.shop.xn--bcher-kva.test" is never found for "From: <ceo@shop.bücher.test>". Only
the organizational domain is asked for in A-labels (`:1281`, by way of the Public Suffix
List), so its policy applies instead: a subdomain's "p=reject" under an organizational
"p=none" lets the forged message through, and a domain's "adkim=s" is never seen. RFC
8616 §6: RFC 7489 §6.6.1 "is updated to say that all U-labels in the domain are converted
to A-labels before further processing." Tests:
`The_policy_of_an_author_domain_in_U_labels_is_the_record_of_its_A_labels`,
`Strict_alignment_compares_an_author_domain_in_U_labels_by_its_A_labels`;
`The_organizational_policy_applies_to_an_author_domain_in_U_labels` is the guard.

Fixed: `VerifyDmarcAsync` takes the From domain in A-labels from the start, and alignment
compares A-labels on both sides.

### V-26
**Closed** in [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) (`24b28a2c`). **c=relaxed was read as relaxed/relaxed, not relaxed/simple** (`DNSVerifier.cs:1270`:
a c= tag of one name is taken for both, header and body). RFC 6376 §3.5, c=: "If only one
algorithm is named, that algorithm is used for the header and "simple" is used for the body.
For example, "c=relaxed" is treated the same as "c=relaxed/simple"". The body hash of such a
signature is computed over the body relaxed (§3.4.4: white space runs to one space, none at
the ends of lines), where the signer hashed it simple (§3.4.3: as it is, but for the empty
lines at its end). Both ways it goes wrong: a valid signature with c=relaxed over a body with
two spaces in a line, or one at its end, fails - and DMARC with it; and white space put into a
signed body after signing - "Pay 10 EUR." made "Pay 10   EUR.  " - is not noticed, the
signature verifies. Tests: `A_signature_with_c_relaxed_hashes_the_body_simple`,
`White_space_added_to_a_body_signed_with_c_relaxed_breaks_the_signature`; guard:
`A_signature_with_both_canonicalizations_named_verifies` - c=relaxed/simple and
c=relaxed/relaxed.

Fixed: a c= tag of one name is that name for the header and "simple" for the body.

### V-27
**Closed** in [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) (`24b28a2c`). **A DKIM-Signature with a tag named twice was taken, the last value of it applied**
(`DNSVerifier.cs:1208`, `:1221`: the tags go into a dictionary, a later one over an earlier).
RFC 6376 §3.2: "Tags with duplicate names MUST NOT occur within a single tag-list; if a tag
name does occur more than once, the entire tag-list is invalid". A signature of signer.test
that names `d=author.test; d=signer.test` verifies, for signer.test - and a reader of the
field that takes the first d= takes it for the author's own signature; the same parse gives
the d= that Authentication-Results and DMARC are told. A signature with v= or s= twice
verifies as well. Tests: `A_DKIM_Signature_with_d_twice_is_invalid`,
`A_DKIM_Signature_with_a_tag_named_twice_is_invalid` - v= twice, s= twice, the same value both
times.

Fixed: a DKIM-Signature that names a tag twice fails, and so does a key record; the names of
tags are case-sensitive (§3.2: "Tags MUST be interpreted in a case-sensitive manner"), so "D="
is a tag of no meaning, not "d=".

### V-28
**Closed** in [Vanaheimr/Hermod#343](https://github.com/Vanaheimr/Hermod/pull/343) (`24b28a2c`). **A key record with v=DKIM1 after another tag, or with a tag named twice, was used**
(`DNSVerifier.cs:1690`: a record that does not begin with v= is a key record, whatever it says
after; `:1250`, `:1261`: its tags go into a dictionary, a later one over an earlier). RFC 6376
§3.6.1, v=: "If specified, this tag MUST be set to "DKIM1" (without the quotes). This tag MUST
be the first tag in the record"; §3.2: a tag-list with a tag named twice "is invalid"; §6.1.2:
"If the result returned from the query does not adhere to the format defined in this
specification, the Verifier MUST ignore the key record and return PERMFAIL (key syntax error)".
`k=rsa; v=DKIM1; p=...` and `v=DKIM1; k=rsa; k=rsa; p=...` verify a signature. Tests:
`A_key_record_not_to_be_used_is_not_used` - v=DKIM1 not the first tag, a tag named twice;
guards: the same test for a record beginning with v=DKIM2, which is discarded already, and
`A_key_record_as_RFC_6376_has_it_is_used` - v=DKIM1 first, no v=, white space around the
tags (§3.2: tag-spec = [FWS] tag-name [FWS] "=" [FWS] tag-value [FWS]).

Fixed: a key record with a v= that is not its first tag, or with a tag named twice, is not
used; one without v= is, as before.

The thirty-first round's verifier tests (`DkimWhiteSpaceTests`) sign with the suite's own
signer over the UTF-8 octets of the message, as every other signer does, and verify with
`DNSVerifier.VerifyDkimAsync`. Covered without a finding: spaces and tabs at the end of a line
are deleted and runs of them are one space, so a signature still verifies after its white
space was changed; a bh= with white space that hashes another body does not verify.

### V-29
**Closed** in [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) (`1105a05e`). **The relaxed canonicalization took octets 0xA0 and 0x85, and a form feed, for white
space** (`DNSVerifications/DkimCanonicalization.cs:149`, `.TrimEnd()` of each
line of the body; `:126`, `.Trim()` of a header field value). The message is read one character
per octet (`MessageOctets.ToText`), and .NET's `Trim` takes every character for white space
that Unicode does - among them U+00A0 NO-BREAK SPACE and U+0085 NEXT LINE, the octets 0xA0 and
0x85, and the form feed. RFC 6376 §3.4.4, relaxed body: "Ignore all
whitespace at the end of lines"; §3.4.2, relaxed header: "Delete all WSP characters at the end
of each unfolded header field value"; and §2.8: "WSP = SP / HTAB" - a space or a tab, nothing
else. 0xA0 is the last octet of à (C3 A0) and of the NO-BREAK SPACE (C2 A0), 0x85 that of ą
(C4 85) and х (D1 85): a line of a mail in French, Polish or Russian that ends in one of them
loses that octet before it is hashed, where the signer hashed it - a valid signature with
c=relaxed/relaxed, what most signers use, fails, and DMARC with it. So does one over a line that
ends in a form feed, or a Subject in UTF-8 (RFC 6532) that ends in ą or à. Tests:
`A_relaxed_body_whose_line_ends_in_no_WSP_verifies` - à, ą, х, a NO-BREAK SPACE, a form feed;
`A_relaxed_header_field_that_ends_in_no_WSP_verifies` - ą, à; guard:
`White_space_that_is_WSP_is_deleted_at_the_end_of_a_line`.

Fixed: the relaxed canonicalization of the body and of a header field value deletes spaces and
tabs, and nothing else.

### V-30
**Closed** in [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) (`1105a05e`). **A bh= with white space in it did not verify** (`DNSVerifier.cs:1164`,
`computedBodyHash != bodyHash`: the value of the tag is compared as it is, white space and
all). RFC 6376 §3.5, bh=: "Whitespace is ignored in this value and MUST be ignored when
reassembling the original signature", base64string = ALPHADIGITPS *([FWS] ALPHADIGITPS) (§2.4)
- a signer may fold a long bh= as it folds b=, which the verifier already reads without its
white space. Tests: `A_bh_with_white_space_verifies` - folded after 20 characters, a space in it
and around it; guard: `A_bh_with_white_space_of_another_body_does_not_verify`.

Fixed: bh= is compared with the body hash without its white space
(`DkimCanonicalization.SameBase64`).

The thirty-second round's tests (`DkimResultTests`, `DkimResultDeliveryTests`) sign with the
suite's own signer and verify with `DNSVerifier.VerifyDkimAsync`, and deliver to the server
under a DMARC policy of p=reject. Covered without a finding: a key that does not exist -
NXDOMAIN, or no TXT record - is no temporary error, and with nothing else for the author
p=reject refuses the message; with SPF aligned and passing, a DNS error at the key does not
keep DMARC from passing; a signature over a changed body or Subject fails, and so does one of a
revoked key (§6.1.2: "MUST treat this as a failed signature check").

### V-31
**Closed** in [Vanaheimr/Hermod#349](https://github.com/Vanaheimr/Hermod/pull/349) (`31854e6b`). **A DNS error at the lookup of the key was "no key"** (`DNSVerifier.cs:1705` and
`:1706`, the lookup's exception taken for no record; `:1684` and on, the response code of the
answer never looked at; `:1111`, `DkimResult.Fail`). RFC 6376 §6.1.2: "If the query for the
public key fails to respond, the Verifier MAY seek a later verification attempt by returning
TEMPFAIL (key unavailable)"; RFC 8601 §2.7.1, temperror: "The message could not be verified due
to some error that is likely transient in nature, such as a temporary inability to retrieve a
public key". A SERVFAIL or a timeout at the author's key made the signature fail, as if it had
been verified and had not held; with nothing else for the author, DMARC failed, and p=reject
refused the message - though RFC 7489 §6.6.2 says: "If neither passes and one or both of them
fail due to a temporary error, the Receiver evaluating the message is unable to conclude that
the DMARC mechanism had a permanent failure; they therefore cannot apply the advertised DMARC
policy". Hermod's DMARC evaluation has that case (`:1431`), but no signature ever came to it
as `DkimResult.TempError`. Tests: `A_DNS_error_at_the_key_is_a_temporary_error`,
`A_DNS_error_at_the_authors_key_does_not_apply_p_reject` - SERVFAIL and a timeout each;
guards: `A_key_that_does_not_exist_is_no_temporary_error` - NXDOMAIN, no TXT record;
`A_key_that_does_not_exist_applies_p_reject`,
`A_DNS_error_at_the_key_with_SPF_aligned_passes_DMARC`.

Fixed: the lookup of the key tells a failure - an exception, a timeout, a response code other
than NOERROR and NXDOMAIN - from a key that is not there; a failure is `DkimResult.TempError`,
and DMARC on it is temperror, its policy not applied.

### V-32
**Closed** in [Vanaheimr/Hermod#349](https://github.com/Vanaheimr/Hermod/pull/349) (`31854e6b`). **A signature that could not be evaluated was dkim=fail** (`DNSVerifier.cs:1069`, a
required tag missing; `:1076`, a version other than 1; `:1111`, no key record; `:1120`, a key
record with a tag named twice - each `DkimResult.Fail`). RFC 8601 §2.7.1: "fail: The message
was signed and the signature or signatures were acceptable to the ADMD, but they failed the
verification test(s)"; "permerror: The message could not be verified due to some error that is
unrecoverable, such as a required header field being absent. A later attempt is unlikely to
produce a final result." RFC 6376 §6.1.1 and §6.1.2 end these with PERMFAIL before there is
anything to verify - "signature missing required tag", "incompatible version", "no key for
signature", "key syntax error". Authentication-Results said dkim=fail of a signature whose key
was never published; `DkimResult.PermError`, which the header field and the DMARC reports
know, was never given. Tests:
`A_signature_that_cannot_be_evaluated_is_a_permanent_error` - no bh=, v=2, no key record
(NXDOMAIN, no TXT), a key record with a tag twice; `A_signature_without_a_key_is_reported_as_permerror`;
guards: `A_signature_that_does_not_verify_fails` - the body changed, the Subject changed;
`A_signature_of_a_revoked_key_fails`.

Fixed: a signature with an invalid tag-list, a required tag missing or another version, and one
whose key does not exist or whose key record is invalid, is `DkimResult.PermError`; a revoked
key, and the checks that refuse a signature for what it says, stay `DkimResult.Fail`.

The thirty-fourth round's tests (`DkimTagValueTests`) sign with the suite's own signer, the tag
under test signed with the others, and verify with `DNSVerifier.VerifyDkimAsync`. RFC 6376
§6.1.1: "Implementers MUST meticulously validate the format and values in the DKIM-Signature
header field; any inconsistency or unexpected values MUST cause the header field to be
completely ignored and the Verifier to return PERMFAIL (signature syntax error)." The verifier
reads v=, a=, b=, bh=, d=, h= and s= (`DNSVerifier.cs:1066` to `:1072`), i= (`:1093`) and c=
(`:1176`), and no other tag. Covered without a finding: an x= a day after t= passes, an l= of
the length of the body passes, and so do q=dns/txt and an unknown method before it.

### V-33
**Closed** in [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) (`7ade4cd9`). **A t= or x= of an unexpected value verified as pass** (`DNSVerifier.cs:1066` and on:
neither tag is read). RFC 6376 §3.5: `sig-t-tag = %x74 [FWS] "=" [FWS] 1*12DIGIT`, and x= the
same; "The value of the "x=" tag MUST be greater than the value of the "t=" tag if both are
present." A signature with t=yesterday, an empty t=, t=-5, x=tomorrow, an x= the same as its
t= or an hour before it was dkim=pass, though §6.1.1 ends it with PERMFAIL (signature syntax
error). Test: `A_t_or_x_of_an_unexpected_value_is_a_permanent_error` - the six; guard:
`A_signature_that_expires_after_its_timestamp_passes`.

Fixed: t= and x= are digits - more than 12 of them taken for infinite, as §3.5 allows - and x=
is after t=; anything else is `DkimResult.PermError`.

### V-34
**Closed** in [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) (`7ade4cd9`). **An l= of an unexpected value verified as pass** (`DNSVerifier.cs:1066` and on: l= is
not read, and the body is hashed whole). RFC 6376 §3.5: `sig-l-tag = %x6c [FWS] "=" [FWS]
1*76DIGIT`, and l= "MUST NOT be larger than the actual number of octets in the canonicalized
message body". A signature with l=abc, l=-1, or l=1000 over a body of 8 octets was dkim=pass,
though §6.1.1 ends it with PERMFAIL (signature syntax error). Test:
`An_l_of_an_unexpected_value_is_a_permanent_error` - the three; guard:
`A_signature_whose_l_is_the_length_of_the_body_passes`.

Fixed: l= is digits and no larger than the canonicalized body, or `DkimResult.PermError`; the
body hash is over the first l= octets (§3.7), and octets after them are unsigned content, the
signature `DkimResult.Fail` (§6.1.3).

### V-35
**Closed** in [Vanaheimr/Hermod#353](https://github.com/Vanaheimr/Hermod/pull/353) (`7ade4cd9`). **A q= without a query method the verifier knows verified as pass**
(`DNSVerifier.cs:1066` and on: q= is not read, and the key is looked up in the DNS whatever it
says). RFC 6376 §3.5, q=: "Currently, the only valid value is "dns/txt""; "The only option
defined for the "dns" query type is "txt", which MUST be included"; "Unrecognized query
mechanisms MUST be ignored". A signature with an empty q=, q=dns or q=foo/bar names no way to
its key that the verifier knows, and was dkim=pass, though §6.1.1 ends it with PERMFAIL
(signature syntax error). Test:
`A_q_without_a_query_method_the_verifier_knows_is_a_permanent_error` - the three; guard:
`A_q_with_dns_txt_passes` - q=dns/txt, an unknown method before it.

Fixed: q= is a list of methods none of which is empty, dns only as dns/txt, unknown methods
ignored, and dns/txt among them; anything else is `DkimResult.PermError`.

The thirty-fifth round's tests (`SpfMacroExpansionTests`) evaluate a record with
`DNSVerifier.CheckSpfAsync` against the test's DNS: the record names, by a macro, the name it
looks up, and that name is published, so check_host() passes when the macro expands to it. The
examples of RFC 7208 §7.4 expand as the RFC has them (`SpfMacroTests`); these go past them.
Covered without a finding: %{dr} reverses, %{d2} keeps two labels and %{d127} all of them, a "/"
as delimiter in the domain-spec of exists is read, so is a prefix length after a macro, and
%{p} is "unknown" for a client without a reverse name and for one whose reverse name does not
have its address.

### V-36
**Closed** in [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) (`ecc008c2`). **The transformers of a macro not applied as RFC 7208 §7 has them**
(`SpfMacros.cs:94` to `:117`). §7.1: `transformers = *DIGIT [ "r" ]`, an ABNF string, which is
case-insensitive (RFC 5234 §2.3) - and the syntax check takes an "R" (`DNSVerifier.cs:855`) -
but only a lower-case "r" reverses (`SpfMacros.cs:96`): %{dR} and %{d2R} were read as macros
split on "R", and expanded to the domain unreversed. §7.3: "If a DIGIT is specified, the value
MUST be nonzero", but %{d0} was no syntax error and expanded to all labels (`:117`); "if the
value specifies more parts than are available, all the available parts are used", but a DIGIT
too large for an Int32 (`:94`) - %{d99999999999999999999} - threw, and check_host() was
temperror. Test: `A_transformer_is_applied_as_the_rfc_has_it` - the four; guard:
`A_transformer_is_applied` - %{dr}, %{d2}, %{d127}.

Fixed: an "R" reverses as an "r" does; a DIGIT of 0 - of only zeros - is a syntax error, the
record permerror; a DIGIT too large for an Int32 takes all the labels.

### V-37
**Closed** in [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) (`ecc008c2`). **A "/" as delimiter in the domain-spec of a or mx was a permerror**
(`DNSVerifier.cs:754`, `:435`). §7.1: `delimiter = "." / "-" / "+" / "," / "/" / "_" / "="`;
§5.3: `a = "a" [ ":" domain-spec ] [ dual-cidr-length ]`, mx the same. A "/" within the braces
of a macro is a delimiter, but the syntax check and the evaluation both take the first "/" of
the argument of a and mx for the start of a prefix length: of a:%{d/}.a.macro.test the
domain-spec was "%{d", no macro-string, and the record a syntax error - a:%{d/}.a.macro.test,
the same with /24 after it, and mx:%{d/}.mx.macro.test. `SpfMacros.cs:37` says as much: "macros
that use '/' as a delimiter are not supported". Test:
`A_slash_as_delimiter_in_the_domain_spec_of_a_or_mx_is_no_syntax_error` - the three; guard:
`A_slash_as_delimiter_in_exists_and_a_prefix_length_after_a_macro_are_read`.

Fixed: the prefix length of a and mx begins at the first "/" outside the braces of a macro,
in the syntax check and in the evaluation.

### V-38
**Closed** in [Vanaheimr/Hermod#362](https://github.com/Vanaheimr/Hermod/pull/362) (`ecc008c2`). **%{p} was "unknown" also for a client with a validated name** (`SpfMacros.cs:109`).
§7.3: "The "p" macro expands to the validated domain name of <ip>. The procedure for finding
the validated domain name is defined in Section 5.5"; "If there are no validated domain names
or if a DNS error occurs, the string "unknown" is used." The macro is always "unknown", the
reverse name not looked up: for a client whose reverse name mail.email.macro.test has its
address, exists:%{p}.p.macro.test looked up unknown.p.macro.test. The ptr mechanism validates a
name the same way (§5.5), so the procedure is there. Test:
`The_p_macro_expands_to_the_validated_name_of_the_client`; guard:
`The_p_macro_without_a_validated_name_expands_to_unknown` - no reverse name, a reverse name
without the client's address.

Fixed: where a %{p} asks for it, the reverse names of the client are looked up once per
check_host() - the PTR query counted against the limit of ten - and the first ten validated as
for ptr (§5.5); the domain is preferred, then a subdomain of it, then any validated name, and
"unknown" without one.

### V-39
**Closed** in [Vanaheimr/Hermod#388](https://github.com/Vanaheimr/Hermod/pull/388) (`30b7453f`). **A domain of a single label was looked up and evaluated, not "none" at once**
(`DNSVerifications/DNSVerifier.cs:209`: the SPF record of any domain that parses is looked up).
RFC 7208 §4.3: "If the <domain> is malformed (e.g., label longer than 63 characters,
zero-length label not at the end, etc.) or is not a multi-label domain name, or if the DNS
lookup returns "Name Error" (RCODE 3, also known as "NXDOMAIN" [RFC2308]), check_host()
immediately returns the result "none"." A malformed domain is "none" without a lookup; one of a
single label - `localhost`, `workstation` - is looked up and its record evaluated. The server
takes `MAIL FROM:<news@workstation>`, and refuses the message with 550 5.7.23 when a TXT record
for `workstation` says "-all": a record a single label has in the test's DNS, and one a resolver
may find for it through its search list in a real one - the record of a name in the receiver's
own domain, judging a stranger's mail. Tests: `A_domain_of_a_single_label_is_none_without_a_lookup`
- `localhost`, `workstation`; `A_sender_of_a_single_label_domain_is_not_judged_by_SPF`; guards:
`A_malformed_domain_is_none_without_a_lookup` - an empty label inside and at the start, a label of
66 characters; `A_target_of_a_single_label_is_a_permerror` - include:, redirect= and a: of a
single label (§4.8: domain-end = ( "." toplabel [ "." ] ) / macro-expand);
`A_domain_of_two_labels_is_evaluated`; `A_bounce_from_a_single_label_HELO_is_not_judged_by_SPF`
- the null reverse-path's HELO identity of a single label is passed over already
(`SMTPSession.cs:1433`).

Fixed: the record of a name without a dot is not looked up - check_host() of it is "none", and
an include: or a redirect= whose macro expands to a single label, include:%{l}, a "permerror"
(§5.2, §6.1).

### V-40
**Closed** in [Vanaheimr/Hermod#388](https://github.com/Vanaheimr/Hermod/pull/388) (`30b7453f`). **The HELO identity was checked only for a null reverse-path** (`DNSVerifications/DNSVerifier.cs:62`:
one check_host(), for the reverse-path's domain or, without one, the HELO name's). RFC 7208
§2.3: "It is RECOMMENDED that SPF verifiers not only check the "MAIL FROM" identity but also
separately check the "HELO" identity by applying the check_host() function (Section 4) to the
"HELO" identity as the <sender>"; "This SPF check can only be performed when the "HELO" string
is a valid, multi-label domain name." A client that greets as `forged-helo.test`, whose record
authorizes nobody ("v=spf1 -all"), and sends from a reverse-path that passes is delivered with
`spf=pass smtp.mailfrom=...` and nothing said of the name it gave: neither refused (§8.4: on
"fail" the server "MAY reject") nor recorded as `spf=fail smtp.helo=forged-helo.test` (RFC 8601
§2.7.2: the result names "either "mailfrom" or "helo""). Test:
`The_HELO_identity_is_checked_as_well`; guard:
`An_address_literal_as_HELO_leaves_the_reverse_paths_result_alone`.

Fixed: beside a reverse-path the HELO identity is checked as well, where it is a domain name of
more than one label, with postmaster@ the name as <sender>, and its result goes into
Authentication-Results as one of its own: `spf=fail smtp.helo=forged-helo.test`. It is
recorded, not enforced - DMARC aligns on the reverse-path's result alone (RFC 7489 §4.1); a null
reverse-path keeps its one check, the HELO identity's.

### V-41
**Closed** in [Vanaheimr/Hermod#392](https://github.com/Vanaheimr/Hermod/pull/392) (`0c48eeaf`). **An author the parser could not read was not checked by DMARC**
(`DNSVerifications/DNSVerifier.cs:91`: the From domain is that of the address E-31's parser
found - none, for `"ceo<x"@victim3.test`). RFC 7489 §6.6.1: "The domain in the RFC5322.From
field is extracted as the domain to be evaluated by DMARC", and "The case of a syntactically
valid multi-valued RFC5322.From field presents a particular challenge. The process in this case
is to apply the DMARC check using each of those domains found in the RFC5322.From field as the
Author Domain and apply the most strict policy selected among the checks that fail." A message
`From: "ceo<x"@victim3.test`, whose domain has p=reject, sent from attacker3.test with nothing
of victim3.test to authenticate it, was delivered with `dmarc=none
header.from=attacker3.test` - DMARC not applied, and the domain of the envelope written down as
that of the author (`SMTPSession.cs:1889`). `From: "ceo<x"@victim4.test, <me@attacker4.test>`,
signed by attacker4.test, counted one author (`SMTPSession.cs:2040`), not two, and was delivered
with `dmarc=pass header.from=attacker4.test` - while a reader is shown victim4.test first. Tests:
`An_author_with_an_angle_bracket_in_a_quoted_local_part_is_checked_by_DMARC`,
`A_second_author_does_not_pass_DMARC_beside_one_with_an_angle_bracket_in_its_local_part`;
guard: `An_author_behind_a_quoted_display_name_with_angle_brackets_is_checked_by_DMARC` - a
quoted display-name with "<", ">" and "," in it, the author after it refused with 550.

Fixed: with E-31 the author is read, and DMARC evaluates its domain - `"ceo<x"@victim3.test` is
refused under p=reject, and the From: field with two authors as any that names more than one.
Where From: names no domain, Authentication-Results says `dmarc=none` without a header.from,
instead of the domain of the envelope.

### V-42
**Closed** in [Vanaheimr/Hermod#421](https://github.com/Vanaheimr/Hermod/pull/421) (`dea6cd90`). **A pct= with a sign was read as a number** (`DNSVerifications/DNSVerifier.cs:1885`,
`:1886`: `int.TryParse`, which takes a sign, then clamped to 0 to 100). RFC 7489 §6.3: "pct:
(plain-text integer between 0 and 100, inclusive; OPTIONAL; default is 100)"; §6.4:
`dmarc-percent = "pct" *WSP "=" *WSP 1*3DIGIT`, no sign; §6.3: "Syntax errors in the remainder of
the record SHOULD be discarded in favor of default values (if any) or ignored outright". Under
"v=DMARC1; p=reject; pct=-1" - or pct=-100, or pct=+0 - a message that fails DMARC is sampled
out of the policy as under pct=0, quarantined and not rejected (`:1728`, `ApplyPct`); the
evaluation, and the aggregate report's policy_published, say pct 0. Test:
`A_pct_outside_its_syntax_leaves_the_policy_applied_to_every_message` - pct=-1, pct=-100,
pct=+0; guard: `A_pct_is_read_as_RFC_7489_writes_it` - pct=abc and pct=150 reject, pct=0
quarantines.

Fixed: a pct= of one to three digits, at most 100, is the percentage; any other is 100, and
p=reject rejects the failing message.

RFC 9989 has no pct= any more ([V-49](#v-49)): that p=reject applies in full is right for every
value now, and the case pct=0 is V-49's.

### V-43
**Closed** in [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) (`f235deeb`). **The verifier canonicalized a body "simple" whose last line is a control character
as no line** (`DNSVerifications/DkimCanonicalization.cs:176`: `while (result.EndsWith("\r\n\r\n"))`;
`:179`: `if (!result.EndsWith("\r\n"))` - `String.EndsWith(String)` without a
`StringComparison`, a comparison under the current culture, which leaves out what has no weight
in its collation: the control characters among them); `DNSVerifications/DNSVerifier.cs:1361`: the body of every
signature that names "simple" for it. RFC 6376 §3.4.3: "The "simple" body canonicalization
algorithm ignores all empty lines at the end of the message body. An empty line is a line of
zero length after removal of the line terminator." "It makes no other changes to the message
body." RFC 5322 §3.5: `text = %d1-9 / %d11 / %d12 / %d14-127` - a control character is text of
the body. The body `Report attached.<CRLF><1A><CRLF>` - a DOS end-of-file, as a text file made
on DOS ends - came out as `Report attached.<CRLF><CR><CRLF>`: the line gone, a bare CR left; with
two empty lines after it, as `Report attached.<CRLF><1A>`, without its CRLF. A valid signature
c=relaxed/simple over such a body failed: "Body hash mismatch". Measured with ICU on Windows under
de-DE and on Debian under en_US.UTF-8.
Tests: `A_simple_body_whose_last_line_is_a_control_character_verifies` - 1A, 1B, 7F, 1A with
two empty lines after it; guards: `A_simple_body_with_a_control_character_in_a_line_verifies`
- at the end of a line of other text, inside a line with empty lines after it;
`Empty_lines_added_to_a_simple_body_are_ignored_a_line_of_a_control_character_is_not`.

Fixed: both comparisons are ordinal; a last line of a control character is a line, under every
culture.

### V-44
**Closed** in [Vanaheimr/Hermod#493](https://github.com/Vanaheimr/Hermod/pull/493) (`e61a6b46`). **The "l" and "o" macros of SPF split the sender at its first "@"**
(`DNSVerifications/DNSVerifier.cs:260` to `:262`: `mailFrom.IndexOf('@')`, the local-part before
it, the domain after it - while `:234` takes the domain it converts to A-labels after the
*last* one). RFC 7208 §7.2: "l = local-part of <sender>", "o =
domain of <sender>"; §4.1: "<sender> - the "MAIL FROM" or "HELO" identity". RFC 5321 §4.1.2:
`Mailbox = Local-part "@" ( Domain / address-literal )`, `Local-part = Dot-string /
Quoted-string`, `qtextSMTP = %d32-33 / %d35-91 / %d93-126` - an "@" in quotes is part of the
local-part, and the domain is what follows the last one. For the sender `"a@b"@email.macro.test`
`%{o}` expanded to `b"@email.macro.test` and `%{l}` to `"a`: `exists:%{o}.o.macro.test` looked up
`b"@email.macro.test.o.macro.test`, `a:%{o}` the address of `b"@email.macro.test`, `%{or}`
`test.macro.b"@email` - none of them the names the record means, and so "fail" for a client the
record lets send. Tests: `The_macros_of_a_sender_are_of_its_last_at` (SpfMacroExpansionTests) -
four cases, the sender passed to `DNSVerifier.VerifyAsync` as the server passes its MAIL FROM;
guards: the same test - `%{o}` of a sender without quotes and of one in quotes without an "@",
and `%{l}` of a sender without quotes.

Fixed: the macros take the local-part as `SmtpPath.LocalPartOf` reads it - a quoted local-part
ends at its closing quote - and the domain after the "@" that follows it, as
`SmtpPath.DomainOf` has it: `%{o}` of `"a@b"@email.macro.test` is `email.macro.test`.

### V-45
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**The record is looked up at the From domain, and then at the organizational domain of the Public
Suffix List** (`DNSVerifications/DNSVerifier.cs:1662`), as RFC 7489 §6.6.3 had it. RFC 9989, a Proposed
Standard, obsoletes RFC 7489. §4.10.1: "If no valid DMARC Policy Record is found by the first query, then
perform a DNS Tree Walk to find the Author Domain's Organizational Domain or its Public Suffix Domain"; §4.10:
"If multiple DMARC Policy Records are returned for a single target, they are all discarded", where RFC 7489
ended the discovery. What a large organization publishes for a department is not applied to the names below it,
and what a registry publishes for the names nobody registered is applied to none. §5.3.6: when a DNS query does
not complete, "the Domain Owner Assessment Policy cannot be applied to the message". Tests:
`A_policy_is_found_by_the_walk_up_the_DNS`, six of eleven cases,
`A_walk_from_a_name_of_many_labels_asks_eight_times`, `A_DNS_error_on_the_way_up_applies_no_policy`. Guards: the
other five - the record of the author, of the registered domain, of somebody else.

Fixed: the record is found by the walk up the DNS (`DNSVerifier.TreeWalk.cs`). The Public Suffix List is asked
only where there is no DMARC record.

### V-46
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**Alignment asks the Public Suffix List** (`DNSVerifications/DNSVerifier.cs:1797`). RFC 9989 §4.10.2:
two domains are in relaxed alignment when they have "the same Organizational Domain", and the walk finds that:
with psd=n "this is the Organizational Domain", with psd=y it is "the domain one label below this one in the DNS
hierarchy". A registry that is not in the list - or not yet, in the copy the library has - says by psd=y that
its customers are no one organization; here any of them can sign in the name of any other. The same of a
department that separated itself by psd=n. Tests:
`Names_are_aligned_by_the_Organizational_Domains_the_walk_finds`, four of ten cases,
`An_SPF_pass_of_one_customer_is_none_for_another_one`. Guards: the other six - siblings below one record, a name
and its parent with a record each, strangers.

Fixed: two domains are aligned when the walk finds the same Organizational Domain for both. When the DNS leaves
that open, so does the result.

### V-47
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**Of the record p= and sp= are read** (`DNSVerifications/DNSVerifier.cs:1711`). RFC 9989 §4.10.1: "the
Domain Owner Assessment Policy is taken from the "sp" tag (if any) if the Author Domain exists or the "np" tag
(if any) if the Author Domain does not exist" - which it does not when the DNS answers NXDOMAIN (§3.2.13). An
owner who cannot have sp=reject yet, and wants forgers of made-up names refused, gets nothing for it. An np=
that is no policy makes the record one of p=none, or none at all. Test:
`Np_is_the_policy_of_a_subdomain_that_does_not_exist`, five of nine cases. Guards: a subdomain that exists, no
np=, and `Np_is_not_the_policy_of_the_domain_itself`.

Fixed: np= is read, and applies to a subdomain that does not exist - when the DNS says NXDOMAIN. Without it sp=
applies, and then p=.

### V-48
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**The tag is unknown, and the policy applied as it is** (`DNSVerifications/DNSVerifier.cs:1733`). RFC
9989 §4.7: "if the policy is "quarantine" and the value of the "t" tag is "y", a policy of "none" will be
applied to failing messages; if the policy is "reject" and the value of the "t" tag is "y", a policy of
"quarantine" will be applied to failing messages". It is what an owner who is not sure yet publishes, and the
mail it is not sure of is refused. Tests: `T_y_asks_for_the_policy_one_level_below`, three of seven cases,
`Under_p_reject_with_t_y_a_failing_message_is_quarantined`. Guards: p=none, t=n, a t= that is neither, and none.

Fixed: under t=y the policy one level below applies; `DmarcEvaluation.ExemptedByTestMode` says so.

### V-49
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**`ApplyPct` samples as RFC 7489 §6.6.4 had it** (`DNSVerifications/DNSVerifier.cs:1733`). RFC 9989
§9.3 lists the tag as "historic", Appendix C.5.2 among the tags removed, and "unknown tags MUST be ignored"
(§4.7): Domain Owners are told "that the "pct" tag was usually not accurately applied" (Appendix A.6), and the
policy applies to "any message that produces a DMARC "fail" result". Test:
`A_pct_takes_no_message_out_of_the_policy`, two of three cases. Guard: pct=100; values outside the syntax are
V-42's.

Fixed: pct= takes no message out of the policy. It is kept as it was published, and no more.

### V-50
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**Under p=reject every message that fails is answered with 550** (`SMTPSession.cs:1801`). RFC 9989
§7.4: "It is therefore critical that Mail Receivers MUST NOT reject incoming messages solely on the basis of a
"p=reject" policy by the sending domain", and "In the absence of other knowledge and analysis, Mail Receivers
MUST treat such failing mail as if the policy were "p=quarantine" rather than "p=reject"." What fails and is
genuine is the mail of a mailing list, which breaks the signature, and whose server takes the 550 for a mailbox
that is gone: the recipients are taken off the list. RFC 7489 had no such rule (§6.7 of it, a MAY), and a fix
changes what operators are used to: who wants to refuse needs a way to say so. Test:
`A_message_is_not_refused_for_p_reject_alone`. Guards: `A_message_that_SPF_disowns_is_refused_as_before` - that
is other knowledge -, and p=none, under which nothing happens.

Fixed: a message that fails under p=reject is taken and marked as under p=quarantine. It is refused when the SPF
record disowns the client by "-all", or when `SMTPServerConfig.RejectOnDmarcPolicy` says so - which is how an
operator refuses as before.

### V-51
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**The policy is written as a comment** (`SMTPSession.cs:2351`: "(p=quarantine)"). No requirement: RFC
9989 §9.1 registers the property, "The evaluated DMARC policy applied / to be applied after policy options have
been processed. Must be "none", "quarantine", or "reject"." A filter that has to quarantine has nothing else to
read it from than the comment. Test: `Authentication_Results_names_the_evaluated_policy`, three cases. Guard: a
domain without a record.

Fixed: `policy.dmarc` has the policy that applied, after np=, sp= and t=.

### V-52
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The line for the zone file has the domain and the selector as they were given**
(`DNSVerifications/DkimKeyGenerator.cs:60`). RFC 6376 §3.5, of d=: "Internationalized domain names MUST be
encoded as A-labels", and of s=: "Internationalized selector names MUST be encoded as A-labels". The signer
writes them so, and a verifier asks for that name: with the line in the zone as it is, the key is not found.
Test: `The_generated_key_record_has_its_name_in_A_labels`, two of four cases. Guards: a domain in A-labels, and
a selector with a dot.

Fixed: the name of the record has the domain and the selector in A-labels.

### V-53
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The file is named after the selector alone, and written whatever is there**
(`DNSVerifications/DkimKeyGenerator.cs:75`). No requirement on a file; RFC 6376 §3.1: "Signers are ill-advised
to reuse selectors for new keys. A better strategy is to assign new keys to new selectors." Two domains with the
selector "mail" share one file: the key of the first is gone, cannot be had again, and every message signed in
its name fails. Test: `A_key_is_not_saved_over_another_one`, two of three cases. Guard: two selectors.

Fixed: `SaveKeyPair` throws an `IOException` when a key of that selector is in the directory. The private key is
readable for its owner alone where the system has such rights.

### V-54
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The prefix length is looked for at the first "/"** (`DNSVerifications/DNSVerifier.cs:573`). RFC 7208
§7.1 has "/" among the characters of a name (macro-literal = %x21-24 / %x26-7E), and a dual-cidr-length is
digits at the end. No host has such a name, but the record keeps to the syntax, and a permerror takes away what
its other mechanisms say. Tests: `A_name_with_a_slash_is_a_name`, three cases, and
`A_name_with_a_slash_has_the_result_of_the_suite` with the four cases of OpenSPF. Guard:
`A_prefix_length_is_read_as_before`, five cases.

Fixed: a prefix length is "/" and digits at the end of the argument, and every "/" before that is one of the name.

### V-55
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`ParseDmarcRecord` writes one over the other** (`DNSVerifications/DNSVerifier.cs:1982`).
RFC 9989 §4.7: "DMARC Policy Records follow the extensible "tag-value" syntax for DNS-based key
records defined in DKIM", and RFC 6376 §3.2: "if a tag name does occur more than once, the entire
tag-list is invalid". RFC 9989 §4.8 says it otherwise, and comes to the same: "Syntax errors in the
remainder of the record MUST be discarded in favor of default values (if any) or ignored outright" -
a p= that is there twice is no p=. Test: `A_record_with_a_tag_twice_asks_for_nothing`, two cases.
Guard: `A_record_with_every_tag_once_is_the_policy`.

Fixed: a tag that is there twice says nothing, neither its first value nor its last. With p= twice the record asks
for nothing.

### V-57
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**A From whose domain is no name of RFC 5321 counts as one without a domain**, and DMARC is "none".
RFC 5322 §3.4.1 has domain = dot-atom, and §3.2.3 "_", "-" and "!" in it: `From: <ceo@x_y.author.test>` is a
valid message, and RFC 9989 §5.3.1 has the receiver take "the domain in the RFC5322.From header field as the
Author Domain", §4.10.1 look above it. author.test asks for mail in the name of its subdomains to be rejected;
with an underscore it is delivered, and the reader sees a name under author.test. Test:
`An_author_domain_of_any_dot_atom_is_under_the_policy`, four cases. Guards:
`An_author_domain_that_names_a_host_is_under_the_policy`, `An_author_domain_without_a_policy_has_none`.

Fixed: the domain of a mailbox in a message is any dot-atom, so the walk up the DNS begins at it. A name the DNS
has no room for does not exist, and np= is for it. What an envelope may have has not changed.

### V-56
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**One clause is written** (`SMTPSession.cs:2357`), without header.b. No requirement: RFC 8601 §2.7.1:
"The ability to report different DKIM results for a message with multiple signatures is described in [RFC6008]".
Of a message signed by its author and by a list, what reads the field learns of one, and a broken signature
beside a valid one is not seen. Tests: `Authentication_Results_has_a_result_for_every_signature`,
`Authentication_Results_tells_a_broken_signature_from_a_valid_one`. Guard:
`Authentication_Results_has_one_result_for_one_signature`.

Fixed: with more than one signature each has its result, with header.d and header.b: eight characters of b=, and
more where two begin the same. `DnsVerificationResult.DkimSignatures` has them for a program.

### V-58
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The default names seven fields** (`DNSVerifications/DkimConfig.cs:34`; the same in
`Arc/ArcConfig.cs:33`). RFC 8058 §4: the List-Unsubscribe and List-Unsubscribe-Post header fields "MUST be
covered by the signature and included in the "h=" tag of a valid DKIM-Signature header field" - a newsletter
that leaves through Hermod has no one-click unsubscription anywhere. The others are a recommendation, RFC 6376
§5.4.1: "select those fields that constitute the "core" of the message content" - a Reply-To that is not signed
can be put in by anybody on the way, and the signature holds. Tests:
`A_signature_covers_a_one_click_unsubscription`, `A_signature_covers_the_core_of_a_message`, five cases. Guard:
`A_signature_covers_the_author_and_the_subject_and_no_trace`.

Fixed: the default of `SignedHeaders`, of DKIM and ARC, is the core RFC 6376 §5.4.1 names: Reply-To, Cc,
In-Reply-To, References, the Resent- and the List- fields as well. Who has set it keeps what they set.

### V-59
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**What is no tag is passed over** (`DNSVerifications/DNSVerifier.cs:1596`): nothing between two
semicolons, something without "=", a name that is none. RFC 6376 §6.1.1: "Implementers MUST meticulously
validate the format and values in the DKIM-Signature header field; any inconsistency or unexpected values MUST
cause the header field to be completely ignored", and §6.1.2 of a record that "does not adhere to the format
defined in this specification, the Verifier MUST ignore the key record". dkimpy refuses them too. Tests:
`A_DKIM_Signature_whose_tag_list_is_none_is_ignored`, `A_key_record_whose_tag_list_is_none_is_ignored`, four
cases each. Guard: `What_is_a_tag_list_stays_one`, four cases.

Fixed: `DNSVerifier.TagListError` reads the whole list. An empty tag, one without "=" and one whose name is none
make the signature, or the key record, a permerror.

### V-60
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The domain is taken from the tag as it is written** (`DNSVerifications/DNSVerifier.cs:1328`). RFC
6376 §3.5 has i= in dkim-quoted-printable; its ABNF has the "@" and the domain in plain, and a signer that
encodes them anyway is one whose signatures fail here and hold with Mail::DKIM. Test:
`The_identity_of_a_signature_is_read_as_dkim_quoted_printable`, two cases. Guard:
`The_domain_of_the_identity_is_compared`, three cases.

Fixed: i= is decoded before its domain is compared.

### V-61
**Closed** in [Vanaheimr/Hermod@cfcb2c3c](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).
**The target of a CNAME is read as a host name** (`DNS/ResourceRecords/CNAME.cs:107`, not below
SMTP/), and what is none makes the whole answer unreadable: a temporary error. RFC 2181 §11: "any binary string
whatever can be used as the label of any resource record", and "any binary string can serve as the value of any
record that includes a domain name as some or all of its value (SOA, NS, MX, PTR, CNAME, and any others that may
be added)". Who has mail sent by a provider points `selector._domainkey` and `_dmarc` at names of the provider
that begin the same way. No signature of such a domain holds; and with its policy not found, DMARC is a
temporary error and p=reject refuses nothing. The tests before had a stub in the place of the DNS client, and
could not see it. Tests: `A_DKIM_key_behind_an_alias_verifies`,
`A_DMARC_policy_behind_an_alias_is_the_policy`, two cases each.

Fixed: a name in a record is the octets it came as, with the escapes of RFC 1035 §5.1 where it is written.

### V-62
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Only a SubjectPublicKeyInfo is** (`DNSVerifications/DNSVerifier.cs:1472`). RFC 6376 §3.6.1, k=: "The
"rsa" key type indicates that an ASN.1 DER-encoded [ITU-X660-1997] RSAPublicKey (see [RFC3447], Sections 3.1 and
A.1.1) is being used in the "p=" tag" - though most publish the other one, and the examples of the RFC do. The
signature of who keeps to the letter fails, and DMARC with it. Test:
`A_key_published_as_an_RSAPublicKey_verifies`. Guards: `A_key_published_as_a_SubjectPublicKeyInfo_verifies`,
`An_RSAPublicKey_is_checked_as_any_key`.

Fixed: a key that is no SubjectPublicKeyInfo is read as an RSAPublicKey.

### V-63
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Each lookup has its timeout, all together have none** (`DNSVerifications/DNSVerifier.cs:215`). A
SHOULD - RFC 7208 §4.6.4: "MTAs or other processors SHOULD impose a limit on the maximum amount of elapsed time
to evaluate check_host(). Such a limit SHOULD allow at least 20 seconds. If such a limit is exceeded, the result
of authorization SHOULD be "temperror"". Whoever sends a message chooses the name server that is asked, and how
long the session waits for it - longer than a client does, which then sends the message again. Test:
`The_evaluation_of_a_record_ends_in_time`. Guard: `An_evaluation_of_twelve_seconds_comes_to_its_result`.

Fixed: an evaluation that takes more than 20 seconds is a temperror, and the log says so.

## ARC

RFC 8617 as `ArcValidator` checks the chain of every unauthenticated message and the
server writes `arc=` into Authentication-Results (`ArcValidationTests`), and as
`ArcSealer` seals (`ArcSealerTests`) - Hermod's server never calls the sealer; a
forwarder built on Hermod would. The chains are sealed, and Hermod's seals validated, by
the suite's own ARC implementation (`TestArc`), which `ArcToolingTests` checks. Covered
without a finding: one and two sets pass; a changed body, a gap in the instances, an
instance twice, cv=pass at instance 1 and cv=fail fail; Hermod's first seal and a seal on
a passing chain validate, with cv=none and cv=pass, no v= in the AMS, no h= in the AS.

### A-1
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`63fcf3cd`).
**No limit of 50 ARC sets - and an instance that kept the validator counting
forever** (`Arc/ArcChain.cs:70` and `:75`): `n` is the highest i= of any ARC header field,
and `for (var i = 1; i <= n; i++)` counts up to it. A chain of 51 sets passes; RFC 8617
§5.2 step 1: "The maximum number of ARC Sets that can be attached to a message is 50. If
more than the maximum exist, the Chain Validation Status is "fail"", and §4.2.1:
"Instance tag values can range from 1-50 (inclusive)". With `i=2147483647`, `i++` wraps
to a negative number before it gets past `n`, and the loop never ends: the session hangs
in a loop that keeps a core busy, for one header line in one message from anyone - the
validation runs on every message from a client that did not sign in. Tests:
`More_than_50_ARC_sets_fail`, `An_instance_number_beyond_50_is_answered_at_once` (on a
fixture of its own; against `287d1c43`, its session was still counting when the test ended).

Fixed: a chain whose highest instance is above 50 fails before any loop runs, and
`MaxInstance` is the highest instance found (§5.1). The sealer does not seal past 50,
and a set sealed with cv=fail signs only its own set (§5.1.2).

### A-2
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`ebf94993`).
**An ARC-Seal with an h= tag was accepted** (`Arc/ArcValidator.cs:145`,
`VerifySealAsync`): nothing looks for it. RFC 8617 §4.1.3: "the DKIM "h" tag is NOT
allowed and, if found, MUST result in a cv status of "fail"". Test:
`An_ARC_Seal_with_an_h_tag_fails`.

Fixed: an h= tag in an ARC-Seal fails the chain.

### A-3
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`c6aecb17`).
**A tag twice in a tag-list: the last one counted** (`Arc/ArcChain.cs:148`,
`tags[name] = value`): `cv=fail; ...; cv=pass` reads as pass. RFC 6376 §3.2, whose
tag-lists ARC uses: "Tags with duplicate names MUST NOT occur within a single tag-list;
if a tag name does occur more than once, the entire tag-list is invalid". Test:
`An_ARC_Seal_naming_cv_twice_fails`.

Fixed: the tag-list is invalid and the chain fails; an ARC header field without a valid
instance makes the chain malformed.

### A-4
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`480f58d4`).
**The sealer sealed a failed chain once more** (`Arc/ArcSealer.cs:68` and `:72`):
it adds a set with cv=fail on top of one whose seal already says cv=fail. RFC 8617 §5.1
step 2: with "the most recent AS reporting "cv=fail", there is no need to proceed and the
algorithm stops here". Test: `A_chain_that_failed_is_not_sealed_again`.

Fixed: a message whose newest seal says cv=fail is returned unchanged.

### A-5
**Closed** in [Vanaheimr/Hermod#260](https://github.com/Vanaheimr/Hermod/pull/260) (`67932b32`).
**The AMS signed ARC header fields if the configuration named them**
(`Arc/ArcSealer.cs:86`, `_config.SignedHeaders.Split(':')`): the list is taken as it is.
RFC 8617 §4.1.2: "ARC-related header fields (ARC-Authentication-Results,
ARC-Message-Signature, and ARC-Seal) MUST NOT be included". Test:
`The_AMS_signs_no_ARC_header_field`.

Fixed: ARC header fields are never in the AMS h=, whatever the configuration lists.

### A-6
**Closed** in [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) (`1105a05e`). **The ARC-Message-Signature was not read as a DKIM-Signature**
(`Arc/ArcValidator.cs:125`, `GetValueOrDefault("c", "relaxed/relaxed")`; `:126`, a c= of one
name taken for both; `:131`, `computed != bodyHash`). RFC 8617 §4.1.2: the AMS "is
syntactically and semantically identical to a DKIM-Signature header field", and RFC 6376 §3.5
reads its tags: "If no canonicalization algorithm is specified, the Signer MUST use
"simple/simple""; "If only one algorithm is named, that algorithm is used for the header and
"simple" is used for the body"; bh=: "Whitespace is ignored in this value". An AMS without c=,
made simple/simple, fails; one with c=relaxed over a body with two spaces in a line fails, and
white space put into the body after sealing goes unnoticed; one with a folded bh= fails - the
same as V-26 and V-30, in the validator of ARC. Tests: `An_AMS_without_c_is_simple_simple`,
`An_AMS_with_c_relaxed_hashes_the_body_simple`,
`White_space_added_to_a_body_sealed_with_c_relaxed_fails`, `An_AMS_with_bh_folded_passes`;
guard: `An_AMS_with_both_canonicalizations_named_passes` - c=relaxed/simple, c=simple/simple.
The suite's sealer, `TestArc`, writes the AMS with c= as given, or without it, and its tags as a
test changes them.

Fixed: the validator reads the c= of an AMS as the DKIM verifier reads it
(`DkimCanonicalization.ParseMethods`) - none is simple/simple, one name is that name and simple
- and compares its bh= without white space.

### A-7
**Closed** in [Vanaheimr/Hermod#352](https://github.com/Vanaheimr/Hermod/pull/352) (`b0386737`). **The sealer's AMS signed From only when the configuration named it**
(`Arc/ArcSealer.cs:120`, `_config.SignedHeaders.Split(':')`: the names configured, of those the
message has, and no other). RFC 8617 §4.1.2: the AMS "is syntactically and semantically
identical to a DKIM-Signature header field", and RFC 6376 §5.4: "The From header field MUST be
signed (that is, included in the "h=" tag of the resulting DKIM-Signature header field)". A
sealer configured with "to:subject", or with nothing, sealed an AMS that says nothing of the
author. Test:
`A_sealer_configured_without_From_signs_From_all_the_same` - to:subject, nothing configured;
guard: `The_AMS_of_the_default_configuration_signs_From`.

Fixed: the sealer puts From first in the h= of its AMS when the configuration does not name it;
a configuration that names it keeps its order.

### A-8
**Closed** in [Vanaheimr/Hermod#399](https://github.com/Vanaheimr/Hermod/pull/399) (`4fff7e59`). **The key of an ARC signature was taken without the checks of a DKIM key**
(`DNSVerifications/DNSVerifier.Arc.cs:36` to `:41`: the key record is reduced to its p= tag;
`Arc/ArcValidator.cs:191`: whatever RSA key that is verifies the AMS and the AS). RFC 8617 §5.2:
"Canonicalization, hash functions, and signature validation methods are imported from
[RFC6376]", which RFC 8301 updates - §3.2: "Verifiers MUST NOT consider signatures using RSA
keys of less than 1024 bits as valid signatures"; RFC 6376 §6.1.2: "If the "h=" tag exists in
the public-key record and the hash algorithm implied by the "a=" tag in the DKIM-Signature
header field is not included in the contents of the "h=" tag, the Verifier MUST ignore the key
record", and "If the public-key data is not suitable for use with the algorithm and key types
defined by the "a=" and "k=" tags ... the Verifier MUST immediately return PERMFAIL"; §3.6.1,
s=: "Verifiers for a given service type MUST ignore this record if the appropriate type is not
listed", v=: "MUST be the first tag in the record"; §3.2: "if a tag name does occur more than
once, the entire tag-list is invalid". The DKIM verifier checks each of these
(`DNSVerifier.cs:1289` to `:1329`, `:1395`); the validator of ARC none: a chain sealed with a key
of 512 bits - one that can be factored, and the chain forged with it - passed, and so did one
whose key record says h=sha1, s=other or k=ed25519, names k= twice, or puts v=DKIM1 after k=.
`arc=pass` is what the server writes into Authentication-Results, and what the sealer seals on
as cv=pass (`Arc/ArcSealer.cs:105`). Tests: `An_ARC_set_sealed_with_a_key_of_512_bits_fails`,
`An_ARC_set_whose_key_record_is_not_to_be_used_fails` - the five; guards:
`An_ARC_set_sealed_with_a_key_of_1024_bits_passes`,
`An_ARC_set_whose_key_record_is_as_RFC_6376_has_it_passes` - h=sha1:sha256, s=email, s=*, no v=,
no k=.

Fixed: the validator refuses an RSA key of fewer than 1024 bits, and the key lookup of ARC gives
no key for a record not to be used for an rsa-sha256 signature - a tag twice, v= not first, a k=
other than rsa, an h= without sha256, an s= without email or "*" (`DNSVerifier.UnusableForArc`,
the checks of the DKIM verifier).

### A-9
**Closed** in [Vanaheimr/Hermod#399](https://github.com/Vanaheimr/Hermod/pull/399) (`4fff7e59`). **An ARC set DKIM would not take passed** (`Arc/ArcValidator.cs:179`: an a= that is
missing is taken for rsa-sha256; `:137`: the AMS is verified over the fields its h= names,
From among them or not). RFC 8617 §4.1.2: "The AMS header field has the same syntax and
semantics as the DKIM-Signature field"; §4.1.3: the AS takes "a", "b", "d", "s", and "t" from
RFC 6376 §3.5, where a= is "REQUIRED"; RFC 6376 §6.1.1: "If any tag listed as "required" in
Section 3.5 is omitted from the DKIM-Signature header field, the Verifier MUST ignore the
DKIM-Signature header field", and "If the "h=" tag does not include the From header field, the
Verifier MUST ignore the DKIM-Signature header field and return PERMFAIL (From field not
signed)". An AMS without a=, an AS without a=, and an AMS that signs To, Subject, Date and
Message-ID but not From each passed - the last a chain that vouches for a message whose author
anyone may change. Test: `An_ARC_set_DKIM_would_not_take_fails` - the three; guard:
`An_AMS_that_signs_From_alone_passes`. The suite's sealer, `TestArc`, writes the AS with its tags
as a test changes them, and its validator refuses an AMS that does not sign From.

Fixed: an AMS or an AS without a= fails, and so does an AMS whose h= does not name From, or that
has no h=.

### A-10
**Closed** in [Vanaheimr/Hermod#402](https://github.com/Vanaheimr/Hermod/pull/402) (`2434068d`). **An ARC set whose d= or s= is in U-labels failed**
(`DNSVerifications/DNSVerifier.Arc.cs:42`: the key is looked up at `{selector}._domainkey.{domain}`
as the tags give them; `Arc/ArcValidator.cs:52`: the tags of a message given as octets are read
as Latin-1). RFC 8617 §4.1.4: "In all ARC header fields, the d= and s= tags can contain
U-labels", the changes "inherited from DKIM as updated by [RFC8616]"; RFC 8616 §3: "When a domain
name found in a mail header field includes U-labels, those labels are translated to A-labels
before being looked up in the DNS, as described in [RFC5891]." An ARC set sealed under
`d=arc.bücher.test`, on a message sent with SMTPUTF8, was looked up at
`arc._domainkey.arc.bã¼cher.test` - the UTF-8 of "ü" read as two Latin-1 characters, and no
A-labels - and failed; so did one under `s=schlüssel`. The DKIM verifier reads the same tags as
UTF-8 and looks up their A-labels (`DNSVerifier.cs:1267`). Test:
`An_ARC_set_whose_key_is_named_in_U_labels_passes` - d=, s=; guard:
`An_ARC_set_whose_key_is_named_in_A_labels_passes`.

Fixed: the validator gives the key lookup the d= and s= of a message given as octets as the
UTF-8 they are (`DNSVerifier.Utf8OfOctets`), and the lookup goes to their A-labels
(`Idna.ToAscii`) - both as the DKIM verifier does.

### A-11
**Closed** in [Vanaheimr/Hermod#402](https://github.com/Vanaheimr/Hermod/pull/402) (`2434068d`). **The values of the tags of an AMS and an AS were not checked as DKIM's**
(`Arc/ArcValidator.cs:112`, `:156`: of the tags only those it needs are read). RFC 8617 §4.1.2:
"The AMS header field has the same syntax and semantics as the DKIM-Signature field"; §4.1.3:
the AS takes t= from RFC 6376 §3.5 - where `sig-t-tag` and `sig-x-tag` are 1*12DIGIT, "The value
of the "x=" tag MUST be greater than the value of the "t=" tag if both are present", `sig-l-tag`
is 1*76DIGIT and l= "MUST NOT be larger than the actual number of octets in the canonicalized
message body", and of q= "The only option defined for the "dns" query type is "txt", which MUST
be included", "Unrecognized query mechanisms MUST be ignored". RFC 6376 §6.1.1: "any
inconsistency or unexpected values MUST cause the header field to be completely ignored and the
Verifier to return PERMFAIL (signature syntax error)". The DKIM verifier checks these
(`DNSVerifier.cs:1235`, `OptionalTagError` - V-33 to V-35); the validator of ARC passed an AMS
with t=yesterday, t=-5, x=tomorrow, x= the same as t= or before it, l=abc, l=1000 of a body of 23
octets, q=dns and q=foo/bar, and an AS with t=yesterday. Test:
`An_ARC_set_with_a_tag_of_an_unexpected_value_fails` - the ten; guard:
`An_ARC_set_with_tags_as_RFC_6376_has_them_passes` - x= a day after t=, l= the length of the
body, q=dns/txt, q=foo/bar:dns/txt.

Fixed: the AMS goes through the DKIM verifier's own check of t=, x=, l= and q=
(`DNSVerifier.OptionalTagError`), and fails where its l= is not the length of the canonicalized
body - after a shorter one stands content nobody signed, as the DKIM verifier has it (RFC 6376
§6.1.3); of the AS its t= is checked, the one of these tags it has.

### A-12
**Closed** in [Vanaheimr/Hermod#441](https://github.com/Vanaheimr/Hermod/pull/441) (`f8caa66f`). **The AAR of a hop that authenticated nothing said nothing**
(`Arc/ArcSealer.cs:110`: with results that are empty or white space, the AAR is the instance and
the authserv-id, and nothing after it). RFC 8617 §4.1.1: `arc-info = instance [CFWS] ";"
authres-payload`, and "The AAR header field is similar in syntax and semantics to an
Authentication-Results field [RFC8601]"; RFC 8601 §2.2: `authres-payload = [CFWS] authserv-id
[ CFWS authres-version ] ( no-result / 1*resinfo ) [CFWS] CRLF`, `no-result = [CFWS] ";" [CFWS]
"none"` - "the special case of "none" is used to indicate that no message authentication was
performed". `Seal(message, "forwarder.example", "", ...)` writes `ARC-Authentication-Results:
i=1; forwarder.example`: neither a resinfo nor the no-result, a field no parser of RFC 8601
reads. The chain itself still validates - RFC 8617 §3.4: "The accuracy or syntax of the
authres-payload field does not affect the validity of the ARC Chain itself" -, but the AAR is
what the next hop is to read of this one. Hermod's server does not seal; `ArcSealer` is
public, for an application that forwards. Test:
`An_AAR_of_a_hop_that_authenticated_nothing_says_none` - no results, white space; guard: `An_AAR_carries_the_results_after_the_authserv_id`.

Fixed: an AAR without results ends in "none" - `i=1; forwarder.example; none`; with results it
is as it was, and the chain validates as before.

### A-13
**Closed** in [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) (`f235deeb`). **An AMS that hashes the body "simple" over a last line of a control character
failed** (`Arc/ArcValidator.cs:148`: the body of the AMS canonicalized by
`DkimCanonicalization.CanonicalizeBody` - see V-43). RFC 8617 §4.1.2: "The AMS header field
has the same syntax and semantics as the DKIM-Signature field"; RFC 6376 §3.4.3, as in V-43.
A chain sealed c=relaxed/simple or c=simple/simple over a body whose last line is a DOS
end-of-file or a DEL was "fail" at the server, also with empty lines after it. Test:
`An_AMS_hashing_the_body_simple_over_a_last_line_of_a_control_character_passes` - relaxed/simple
with 1A, 7F, 1A and two empty lines, simple/simple with 1A; guard:
`A_line_of_a_control_character_added_to_a_body_sealed_simple_fails`.

Fixed with V-43: the AMS hashes the body as it is.

### A-14
**Closed** in [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) (`3f5d8fd9`). **An ARC set whose i= was written `+1` or `+01` passed as the set of instance 1**
(`Arc/ArcChain.cs:184`, `InstanceOf`: `Int32.TryParse(s, out var i)`, `NumberStyles.Integer`,
which takes a sign; `:202`: the sets are grouped by it). RFC 8617 §3.9: `position = 1*2DIGIT`,
`instance = [CFWS] %s"i" [CFWS] "=" [CFWS] position`; §5.2 step 3: "Each ARC Set MUST contain
exactly one each of the three ARC header fields (AAR, AMS, and AS)", and "If any of these
conditions are not met, the Chain Validation Status is "fail"". An AAR, an AMS and an AS with
`i=+1`, signed as written, made no ARC set of instance 1 - and `arc=pass`. Tests:
`An_ARC_set_whose_instance_is_no_position_fails` - `+1`, `+01`; guard:
`An_ARC_set_whose_instance_is_a_position_passes` - `01`, `1`.

Fixed: an instance is digits alone - `+1` and `-1` are none, and the chain fails; one or two
digits are their value, more an instance beyond 50 (`Int32.MaxValue`), whose chain fails at
once and is sealed no more, as `i=2147483647` was before.

### A-15
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The AAR is read as the AMS and the AS are** (`Arc/ArcChain.cs:192`, which asks `ParseTags` for the
instance, and that throws at a tag that occurs twice, `:161`). RFC 8617 §4.1.1: `arc-info = instance [CFWS] ";"
authres-payload`, and "the AAR MUST contain the combined authres-payload with all of the authentication results
from within the participating ADMD". RFC 8601 has several results of one method in a field; that no tag may
occur twice (RFC 6376 §3.2) is a rule of tag-lists, and the AAR is none.

A message with two DKIM signatures - of its author and of the service that sent it, which is the ordinary case
of a newsletter - has a chain that fails from the first hop that reports them, and so has one whose comment
contains "; i=2". Tests: `An_AAR_may_have_more_than_one_result_of_a_method`,
`Two_ARC_sets_whose_AARs_have_two_DKIM_results_each_pass`, five cases. Guards: one result of each method,
"none", and an AAR that was changed after sealing.

Fixed: of an AAR the instance at its beginning is read, and what follows is left to who reads the results.

### A-16
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The instance is read with the comments around it** (`Arc/ArcChain.cs:192`). RFC 8617 §3.9: `instance
= [CFWS] %s"i" [CFWS] "=" [CFWS] position`, and §4.1.1 to §4.1.3 have CFWS behind it - comments and folding
white space (RFC 5322 §3.2.2). Test: `An_instance_may_have_comments_around_it`, two of three cases. Guards: a
folded line, and `An_instance_in_a_comment_alone_is_none`.

Fixed: comments around the instance are taken out, and nowhere else: the tags of RFC 6376 have none.

### A-17
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`ParseTags` compares the names of tags without their case** (`Arc/ArcChain.cs:166`). RFC 6376 §3.2:
"Tags MUST be interpreted in a case-sensitive manner", and "Unrecognized tags MUST be ignored"; RFC 8617 §3.9
writes `%s"i"` and `%s"cv"`. A set with an unknown tag B= fails as one with two b=, and one with CV=pass and no
cv= passes. Tests: `Unknown_tags_that_differ_from_known_ones_in_case_are_ignored`,
`An_ARC_Seal_with_CV_in_capitals_has_no_cv`, `An_instance_tag_in_capitals_is_no_instance`. Guard:
`Unknown_tags_and_a_version_are_ignored`.

Fixed: `ParseTags` takes the case of the names into account.

### A-18
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The domain and the selector are written as they are configured** (`Arc/ArcSealer.cs:136`, `:152`).
RFC 6376 §3.5: "Internationalized domain names MUST be encoded as A-labels", and "Internationalized selector
names MUST be encoded as A-labels". Test: `A_sealer_configured_in_U_labels_names_its_key_in_A_labels`. Guard:
one configured in A-labels.

Fixed: d= and s= are written in A-labels.

### A-19
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The length of the key is not looked at** (`Arc/ArcSealer.cs:57`). RFC 8301 §3.2: "Signers MUST use
RSA keys of at least 1024 bits for all keys". Every seal made with a shorter one breaks the chain it is added
to, this validator's included; the DKIM signer of Hermod refuses it. Test: `A_sealer_takes_no_short_key`, two
cases. Guard: a key of 1024 bits.

Fixed: `ArcSealer` throws an `ArgumentException` for an RSA key of less than 1024 bits.

### A-20
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Only the ARC header fields are left out of h=** (`Arc/ArcSealer.cs:124`). RFC 8617 §4.1.2:
"Authentication-Results header fields MUST NOT be included in AMS signatures as they are likely to be deleted by
downstream ADMDs". Test: `The_AMS_signs_no_Authentication_Results`.

Fixed: Authentication-Results is never in h=, configured or not.

### A-21
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`DKIM-Signature` is in h= only when it is configured, and then once** (`Arc/ArcSealer.cs:124`). A
SHOULD - RFC 8617 §4.1.2: "the signature of the AMS header field SHOULD include any DKIM-Signature header fields
already present in the message". Test: `The_AMS_signs_the_DKIM_signatures_of_the_message`, with one and with two
of them. Guard: a message without one.

Fixed: each DKIM-Signature of the message is signed, and h= names the field once for each.

### A-22
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The same in `ArcChain.ParseTags`** (`Arc/ArcChain.cs:178`). RFC 8617 §4.1.3: arc-as-info = instance
[CFWS] ";" tag-list, and §4.1.2: "The AMS header field has the same syntax and semantics as the DKIM-Signature
field". Two cases of the ARC test suite, as_format_inv_tag_key and as_format_tags_sc, want a fail. Test:
`An_ARC_set_whose_tag_list_is_none_fails`, six cases. Guard: `An_ARC_set_with_an_unknown_tag_passes`, two cases.

Fixed: `ArcChain.ParseTags` refuses what [V-59](#v-59) refuses.

### A-23
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**h= is asked for From alone** (`Arc/ArcValidator.cs`). RFC 8617 §4.1.2: "ARC-related header fields
(ARC-Authentication-Results, ARC-Message-Signature, and ARC-Seal) MUST NOT be included in the list of header
fields covered by the signature of the AMS header field" - a rule for the sealer; what a validator does with
such a set the RFC does not say. The ARC test suite (ams_fields_h_includes_as) and dkimpy have it fail. All
three fields cannot be held to it: every set of that suite that is to pass covers an ARC-Authentication-Results.
Test: `An_AMS_that_covers_an_ARC_Seal_fails`. Guard:
`An_AMS_that_covers_an_ARC_Authentication_Results_field_still_passes`.

Fixed: `ArcValidator` fails an AMS whose h= has ARC-Seal. One that has ARC-Authentication-Results passes still.

### A-24
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The same as [V-62](#v-62)**, in a place of its own (`Arc/ArcValidator.cs:255`): the chain fails.
Test: `An_ARC_set_whose_key_is_published_as_an_RSAPublicKey_passes`.

Fixed with [V-62](#v-62).

### A-25
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Only the signatures are folded** (`Arc/ArcSealer.cs:136`, `:166`): h= names DKIM-Signature once for
each that is there, and the results come as they are given, and both are on one line. RFC 5322 §2.1.1: "Each
line of characters MUST be no more than 998 characters". A next hop may refuse the message, or break the line
and with it the seal. Whoever sends a message with 50 signatures in it brings that about. Test:
`The_lines_of_an_ARC_set_have_998_characters_at_most`, two of its three cases. Guard:
`An_ARC_set_of_many_signatures_and_results_validates`.

Fixed: all three fields are folded, to lines of 78 characters where there is a place to fold.

## DMARC reports

RFC 7489 §7 as `DmarcReportService` writes the aggregate report and the failure report
(`DmarcReportTests`, through the service directly; the server feeds it the same
evaluations). Covered without a finding: the report goes to the rua address as a gzipped
`application/gzip` attachment named receiver!policy-domain!begin!end.xml.gz; the subject
names the report domain and the submitter; the XML has feedback, version 1.0, the
metadata, the published policy and one record for two messages alike with their count;
an outside destination receives reports only with its `_report._dmarc` record; a DMARC
failure goes to ruf in the ARF (`Feedback-Type: auth-failure`, `Auth-Failure: dmarc`);
with fo=0 a message that passed is not reported; p=quarantine marks a failing message
(`MessageAuthenticationTests`).

### R-1
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`631f6a92`).
**The aggregate XML lacked elements Appendix C requires**
(`Reporting/DmarcReportXml.cs:49` to `:87`): `sp` only when published, never `fo`, never
`envelope_from`, never the SPF `scope`. RFC 7489 Appendix C: in `PolicyPublishedType`,
`sp` and `fo` have no minOccurs, so one; in `IdentifierType`, `envelope_from` has
`minOccurs="1"`; in `SPFAuthResultType`, `scope` has `minOccurs="1"`. A reader that
validates against the schema refuses the report; one that does not cannot tell a MAIL
FROM result from a HELO one - a null sender is checked on the HELO identity (V-2). Tests:
`The_XML_has_every_element_the_schema_requires`, four cases.

Fixed: `sp` is always written (p when none is published), and so is `fo` (default "0");
each row carries `envelope_from` (empty for a null sender) and the SPF `scope` (mfrom or
helo). Rows that differ in these are no longer merged into one.

### R-2
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`ccf11f89`).
**The size limit of a report URI was ignored** (`Reporting/DmarcReportService.cs:278`,
`u.IndexOf('!')`): `!10m` is cut off and not compared. RFC 7489 §7.2.1: "Any reporting URI
that includes a size limitation exceeded by the generated report ... MUST NOT be used";
if none can take it, a short report SHOULD say so (§7.2.2). Test:
`A_destination_whose_size_limit_the_report_exceeds_receives_none`.

Fixed: limits are parsed, k, m, g and t as powers of two. A rua report is measured as
its gzipped, base64-encoded attachment, a ruf report as the whole message; a destination
whose limit it exceeds is not used, and when none can take it, a short report (§7.2.2)
goes to each destination whose limit that fits.

RFC 9989 has taken the limits out again, in May 2026: a size is now to be ignored
([R-33](#r-33)). The test went with the rule.

### R-3
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`9a092e7e`).
**The Report-ID of the subject was no msg-id** (`Reporting/DmarcReportService.cs:114`
and `:164`): `Report-ID: mx.hermod.test!policy.test!1795115900!94c3...`. RFC 7489
§7.2.1.1 makes it a `msg-id`, from RFC 5322: `"<" id-left "@" id-right ">"`. Test:
`The_Report_ID_of_the_subject_is_a_msg_id`.

Fixed: `Report-ID: <…@reporting-domain>`; the XML `report_id` is the same id without the
angle brackets.

### R-4
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`ccf11f89`).
**The rua of the destination's own record did not replace the policy domain's**
(`DNSVerifications/DNSVerifier.cs:891` to `:892`): the `_report._dmarc` record is looked
for, and only that it begins with v=DMARC1 counts. RFC 7489 §7.1: "If a "rua" or "ruf"
tag is thus discovered, replace the corresponding value extracted from the domain's
DMARC policy record with the one found in this record", on the same host. Test:
`The_destinations_own_rua_replaces_the_policy_domains`.

Fixed: the rua and ruf of the `_report._dmarc` record replace the policy domain's; if
the replacement names another host, neither address is used.

### R-5
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`2e007a1d`).
**Failure reports lacked fields RFC 7489 requires** (`Reporting/ArfReport.cs:77` to
`:87`): Feedback-Type, Version, Original-Mail-From, Arrival-Date, Source-IP,
Reported-Domain, Auth-Failure and a `Delivered-To` that RFC 5965 does not define - no
Identity-Alignment, no SPF-DNS. RFC 7489 §7.3.1: "Identity-Alignment (REQUIRED ...)",
"SPF-DNS (REQUIRED)", and DKIM-Domain, DKIM-Identity, DKIM-Selector "REQUIRED if the
message was signed by DKIM". Tests: `The_failure_report_has_the_fields_RFC_7489_requires`,
two cases.

Fixed: the reports have Identity-Alignment, SPF-DNS (`txt : domain : "record"`), and
DKIM-Domain, DKIM-Identity and DKIM-Selector when the message was signed. `Delivered-To`
is gone.

### R-6
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`3c2c40ad`).
**fo= was read and not used** (`Reporting/DmarcReportService.cs:207` and `:212`):
only a message that failed DMARC is reported. RFC 7489 §6.3: fo=1 - "Generate a DMARC
failure report if any underlying authentication mechanism produced something other
than an aligned "pass" result"; d and s for DKIM and SPF failures whatever the
alignment. Test: `With_fo_1_a_failing_SPF_is_reported_although_DMARC_passed`.

Fixed: fo=0 and fo=1 produce DMARC failure reports, fo=d DKIM reports (`Auth-Failure:
signature`), fo=s SPF reports (`Auth-Failure: spf`). The session hands every evaluation
that has a ruf to the reporter, which decides by fo.

### R-7
**Closed** in [Vanaheimr/Hermod#261](https://github.com/Vanaheimr/Hermod/pull/261) (`c88f40a6`).
**p=reject with pct=0 was p=none** (`DNSVerifications/DNSVerifier.cs:855`,
`if (percent <= 0) return "none";`): a failing message is neither refused nor
quarantined. RFC 7489 §6.6.4: under p=reject, for a message pct= does not select, "the
Mail Receiver SHOULD treat the email as though the "quarantine" policy applies" - pct=0
selects none, so every failing message is quarantined. Domains moving to p=reject start
with pct=0 for exactly that. Test: `Under_p_reject_with_pct_0_a_failing_message_is_quarantined`.

Fixed: pct=0 demotes p=reject to quarantine, as it does for every share pct= does not
select.

RFC 9989 has no pct= any more; what pct=0 was used for is t=y ([V-48](#v-48),
[V-49](#v-49)), and the test is now `Under_p_reject_with_t_y_a_failing_message_is_quarantined`.

### R-8
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **A line break in a report URI went into the report's header and its recipient**
(`Reporting/DmarcReportService.cs:419`: the address of a mailto URI is what follows
"mailto:", as it stands; `:203`: it is the recipient of the report, and `:219`, `:170` and
`ArfReport.cs:65`: its To field; `DNSVerifications/DNSVerifier.cs:1538` keeps a line break
inside a tag value). RFC 7489 §6.4: `dmarc-uri = URI [ "!" 1*DIGIT [ "k" / "m" / "g" / "t"
] ]`, a URI as RFC 3986 has it, which has no CR and no LF; RFC 5322 §2.2: "A field body
MUST NOT include CR and LF except when used in 'folding' and 'unfolding'". The DMARC record
is the policy domain's to publish: `rua=mailto:dmarc@policy.test<CR><LF>Bcc:
victim@policy.test` makes a Bcc field of the report, and a recipient with a line break in
it, which the relay writes into RCPT TO as it is (`SMTPOutboundClient.cs:889`) - the line
break ends the command there, and what follows is a command of its own to the next hop.
Tests: `A_line_break_in_a_report_URI_makes_no_recipient_and_no_header_field` - rua with CR
LF, ruf with CR LF and with LF.

Fixed: the reporter reads a report URI as RFC 6068 §2 has it (`MailtoUri.Addresses`). A
URI with a character RFC 3986 has in none - a line break, a space, a control or a non-ASCII
character - names no address, nor does what decodes to no addr-spec, a percent-encoded
line break among it; the report goes to no such recipient, and no header field comes of it.

### R-9
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **A mailto URI was taken for an address** (`Reporting/DmarcReportService.cs:419`:
what follows "mailto:", percent-encoding, header fields and all). RFC 7489 §6.2: a comma or
an exclamation point that is part of a DMARC URI "MUST be encoded per Section 2.1 of
[URI]", and a Mail Receiver "MUST implement support for a "mailto:" URI"; RFC 6068 §2:
`mailtoURI = "mailto:" [ to ] [ hfields ]`, `to = addr-spec *("," addr-spec )`, and "A
number of characters that can appear in <addr-spec> MUST be percent-encoded".
`mailto:dmarc%21reports@policy.test` names dmarc!reports@policy.test - the report went to
"dmarc%21reports@policy.test"; `mailto:dmarc@policy.test?subject=DMARC%20report` names
dmarc@policy.test - the report went nowhere, its host taken for
"policy.test?subject=dmarc%20report", outside the policy domain and without its consent.
Tests: `A_report_goes_to_the_address_its_URI_names`, two cases; guard:
`A_report_URI_of_the_usual_kind_names_its_address`.

Fixed: the address is percent-decoded in UTF-8, the URI's header fields are no part of it,
and a `to` header field names addresses too. The error report's Submitting-URI is the
address percent-encoded again (`MailtoUri.Of`).

### R-10
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **The SPF record went into the failure report as DNS gave it**
(`Reporting/ArfReport.cs:177` to `:180`: SPF-DNS writes the record in quotes, `\` and `"`
escaped, and nothing else; the record as in S-48, `DNSVerifications/DNSVerifier.cs:643`).
RFC 6591 §4: `spf-dns = "SPF-DNS:" [CFWS] ( "txt" / "spf" ) [CFWS] ":" [CFWS] domain [CFWS]
":" [CFWS] quoted-string [CFWS] CRLF`, and a quoted-string (RFC 5322 §3.2.4) has no CR and
no LF but in folding. The SPF record is the sender's to publish: `v=spf1 -all<CR><LF>
Identity-Alignment: dkim, spf` makes a second Identity-Alignment field of the report, one
that says both identities aligned - the escaped quote it ends with notwithstanding; a bare
LF or CR does the same for a reader that takes it for a line end. Tests:
`A_line_break_in_the_SPF_record_makes_no_field_of_the_failure_report` - CR LF, LF, CR;
guard: `An_SPF_record_of_the_usual_kind_is_the_quoted_string_of_SPF_DNS`.

Fixed: SPF-DNS, the DKIM fields and Reported-Domain go through `HeaderField.Of`, the
store's field of S-48, moved for both to share: each run of control characters is one space,
and a line longer than 998 octets is folded before white space.

### R-11
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **Original-Mail-From was no reverse-path** (`Reporting/ArfReport.cs:88`: the
address of MAIL FROM without its angle brackets). RFC 5965 §3.2: "The format of this field
is defined in section 4.1.2 of [SMTP] as "Reverse-path"", and §3.5: `original-mail-from =
"Original-Mail-From:" [CFWS] reverse-path [CFWS] CRLF`; RFC 5321 §4.1.2: `Reverse-path =
Path / "<>"`, `Path = "<" [ A-d-l ":" ] Mailbox ">"`. The report says
`Original-Mail-From: news@policy.test`; the null reverse-path was `<>` already. Test:
`Original_Mail_From_is_a_reverse_path`; guard:
`For_a_null_reverse_path_Original_Mail_From_is_empty_angle_brackets`.

Fixed: Original-Mail-From is the reverse-path, the mailbox in angle brackets, `<>` for the
null one.

### R-12
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **An IPv6 Source-IP was no IPv6 address literal** (`Reporting/ArfReport.cs:90`:
the address as .NET writes it). RFC 5965 §3.5: `source-ip = "Source-IP:" [CFWS] (
IPv4-address-literal / IPv6-address-literal ) [CFWS] CRLF`; RFC 5321 §4.1.3:
`IPv6-address-literal = "IPv6:" IPv6-addr`. The failure report for a message from
2001:db8::25 says `Source-IP: 2001:db8::25`. Test:
`An_IPv6_Source_IP_is_an_IPv6_address_literal`; guard: `An_IPv4_Source_IP_is_its_dotted_quad`.

Fixed: Source-IP is an address literal: "IPv6:" before an IPv6 address, an IPv4 address
mapped into IPv6 the IPv4 address, and a scope dropped.

### R-13
**Closed** in [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) (`b5141d6c`). **A failure report was sent in answer to an ARF report** (`SMTPSession.cs:1353`:
every message DMARC evaluated under a policy with ruf= goes to the reporter;
`Reporting/DmarcReportService.cs:260` to `:271`: fo= and the hourly budget decide, not what
the message is). RFC 6650 §6, for reports "of messages that fail particular message
authentication checks" that automation sends: "If the message under evaluation by the
Verifier is an ARF [RFC5965] message, a report MUST NOT be automatically generated"; RFC
5965 §2: an ARF message is a multipart/report of report-type "feedback-report"; RFC 7489
§7.3: a DMARC failure report is one (RFC 6591). A failure report from another receiver, or
an abuse report, that fails DMARC at a domain whose policy asks for failure reports is
answered with a failure report - and two reporters that answer reports so send them back
and forth. Tests: `No_failure_report_is_sent_in_answer_to_an_ARF_report` - a DMARC failure
report, an abuse report, the media type in capitals with report-type quoted; guard:
`A_DSN_that_fails_DMARC_is_reported`.

Fixed: `ArfReport.IsArfMessage` says whether a message is an ARF report - multipart/report,
report-type "feedback-report", case-insensitive -, and `SendForensicAsync` asks it before
anything else: no DMARC, DKIM or SPF failure report in answer to one, and nothing taken from
the budget. A DSN, an MDN, a message that is no report are reported as before.

### R-14
**Closed** in [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) (`b5141d6c`). **A failure report was labelled Auto-Submitted: auto-generated**
(`Reporting/ArfReport.cs:69`). RFC 3834 §5.2: auto-generated "MUST NOT be used on a message
issued in direct response to another message", nor "to label [...] other reports of message
(non)receipt or (non)delivery"; auto-replied "SHOULD be used on messages sent in direct
response to another message by an automatic process". A failure report is about one
message, "generated and sent almost immediately after the Mail Receiver detects a DMARC
failure" (RFC 7489 §7.3) - the DMARC, the DKIM and the SPF failure report alike. The
aggregate report, sent once a day about all of them, is auto-generated, as it should be.
Tests: `A_failure_report_is_auto_replied` - fo=0, d, s; guard:
`The_aggregate_report_is_auto_generated`.

Fixed: the failure report - DMARC, DKIM and SPF - says `Auto-Submitted: auto-replied`; the
aggregate report stays auto-generated.

### R-15
**Closed** in [Vanaheimr/Hermod#411](https://github.com/Vanaheimr/Hermod/pull/411) (`8d2b048d`). **A DKIM failure report said `Auth-Failure: signature` of every failed signature**
(`Reporting/DmarcReportService.cs:358`: fo=d asks for the type "signature";
`DNSVerifications/DkimSignatureOutcome.cs:30`: of a signature only its result is kept, not why
it failed - `DNSVerifier.cs:1300`, `:1349` know it). RFC 7489 §7.3: failure reports are ARF "as
augmented by Authentication Failure Reporting [RFC6591]"; RFC 6591 §3.3 tells the ways a
signature fails apart: "bodyhash: The body hash in the signature and the body hash computed by
the verifier did not match", "revoked: The DKIM key referenced by the signature on the message
has been revoked", and "signature: The DKIM signature on the message did not successfully
verify against the header hash and public key"; Appendix B shows a report of the first kind,
`Auth-Failure: bodyhash`. Over the wire, under a policy with fo=d: a signed message with a line
added to its body after signing, and one whose key record is `v=DKIM1; k=rsa; p=` (RFC 6376
§3.6.1: "An empty value means that this public key has been revoked"), each got a report that
says `Auth-Failure: signature`. Tests (`FailureReportFieldTests`):
`A_DKIM_failure_report_on_a_body_changed_after_signing_says_bodyhash`,
`A_DKIM_failure_report_on_a_revoked_key_says_revoked`; guard:
`A_DKIM_failure_report_on_a_header_changed_after_signing_says_signature`.

Fixed: of a signature that fails, `DkimSignatureOutcome.AuthFailure` keeps how - `bodyhash`
where the body hash does not match, `revoked` where p= is empty, `signature` otherwise - and the
DKIM failure report says that type in its Auth-Failure field.

### R-16
**Closed** in [Vanaheimr/Hermod#411](https://github.com/Vanaheimr/Hermod/pull/411) (`8d2b048d`). **A failure report had one SPF-DNS field, for the record at the domain**
(`Reporting/ArfReport.cs:209` to `:213`: one field, of `DmarcEvaluation.SpfRecord`;
`DNSVerifier.cs:1730`: the record of the domain checked, not the ones it led to). RFC 6591
§3.2.6, "Required for SPF Reports": "SPF-DNS: This field MUST appear once for every SPF record
[SPF] used to obtain the SPF result. It MUST include the DNS RRTYPE used, the DNS domain from
which the record was retrieved, and the content of that record."; RFC 7489 §7.3.1 has SPF-DNS
REQUIRED in a DMARC failure report as well. A record `v=spf1 redirect=_spf.domain` takes its
result from the record at `_spf.domain` (RFC 7208 §6.1), and `v=spf1 include:_spf.domain ~all`
evaluates that one first (§5.2). Over the wire, each softfailing: the SPF failure report (fo=s)
of either, and the DMARC failure report (fo=0) of the first, had one SPF-DNS field, for the
domain of MAIL FROM, and none for `_spf.domain`. Test:
`A_failure_report_has_an_SPF_DNS_field_for_every_SPF_record_used` - redirect= with fo=s,
include: with fo=s, redirect= with fo=0; guard:
`A_failure_report_on_one_SPF_record_has_one_SPF_DNS_field`.

Fixed: the SPF evaluation keeps the records its include: and redirect= led to, in the order they
were evaluated (`DmarcEvaluation.SpfRecordsLedTo`), and the failure report writes an SPF-DNS field
for each, after the one for the record of the domain.

### R-17
**Closed** in [Vanaheimr/Hermod#416](https://github.com/Vanaheimr/Hermod/pull/416) (`ba8d6bb2`). **A record of the aggregate report had one dkim result at most, of a passing
signature** (`Reporting/DmarcAggregator.cs:128`, `:129`: a record keeps `DmarcEvaluation.DkimDomain`
and `DkimResult` alone - `DNSVerifier.cs:1711`: the domain of a signature that passes, none where
none passes -; `Reporting/DmarcReportXml.cs:71`: no dkim element without that domain; the
`DkimSignatures` of the evaluation are not read). RFC 7489 §7.2: "The report SHOULD include the
following data:" - among them "The identifier evaluated by DKIM and the DKIM result, if any".
Appendix C: AuthResultType has dkim with minOccurs="0" maxOccurs="unbounded", "There may be no
DKIM signatures, or multiple DKIM signatures"; of DKIMAuthResultType the domain is "The "d="
parameter in the signature", and the result one of none, pass, fail, policy, neutral, temperror,
permerror. A message whose one signature failed, or whose key could not be had, has a record
with no dkim element at all - the domain owner reads it as unsigned; a message the author's
domain signed and a mailing list re-signed, the first failing, has the list's pass alone; and of
two signatures that pass, the second is not reported. Tests (`DmarcReportTests.Records`):
`A_record_has_a_dkim_result_for_every_signature_evaluated` - one that fails, one that fails
beside one that passes, two that pass, one of temperror; guards:
`A_record_of_one_passing_signature_has_its_dkim_result`,
`A_record_of_an_unsigned_message_has_no_dkim_result`.

Fixed: the aggregator keeps every signature of `DmarcEvaluation.DkimSignatures`, with its d=, its
s= and its result, and the record has a dkim element for each, the selector with it; messages
signed by other signatures are other records. A row of a state kept before has the passing
signature it knows, as before.

### R-18
**Closed** in [Vanaheimr/Hermod#416](https://github.com/Vanaheimr/Hermod/pull/416) (`ba8d6bb2`). **A disposition the pct= sampled out gave no reason** (`Reporting/DmarcReportXml.cs:88`:
policy_evaluated has disposition, dkim and spf, never a reason; `Reporting/DmarcAggregator.cs:124`:
of the evaluation the disposition is kept, not that it is not the policy). RFC 7489 §6.6.4: of a
message not subject to the "reject" policy (due to the "pct" tag), "the Mail Receiver SHOULD treat
the email as though the "quarantine" policy applies"; §7.2: the report SHOULD include "The policy
requested by the Domain Owner and the policy actually applied (if different)"; Appendix C:
PolicyEvaluatedType has reason, of PolicyOverrideType - "sampled_out: The message was exempted
from application of policy by the "pct" setting in the DMARC policy record". A failing message
under p=reject; pct=0 is reported as quarantined, one under p=quarantine; pct=0 as delivered,
each without a reason: the record does not tell a message the pct= exempted from one a local
policy let through. Test: `A_disposition_the_pct_sampled_out_has_the_reason_sampled_out` -
p=reject, p=quarantine; guard: `A_disposition_as_the_policy_asks_has_no_reason`.

Fixed: a failing message whose policy applied is not the one requested for it - sp= for a
subdomain under the organizational domain's record, else p= - was sampled out
(`DmarcEvaluation.SampledOut`), and its record's policy_evaluated has the reason `sampled_out`.

RFC 9990 has no `sampled_out` any more, as RFC 9989 has no pct=: the reason is now
`policy_test_mode` ([R-31](#r-31)). Of the tests the guard is left.

### R-19
**Closed** in [Vanaheimr/Hermod#421](https://github.com/Vanaheimr/Hermod/pull/421) (`dea6cd90`). **A fo= outside its syntax asked for no failure report at all**
(`Reporting/DmarcReportService.cs:344`: the values between the colons, whatever they are; `:347`,
`:348`: the default "0" only where there is none; `DNSVerifications/DNSVerifier.cs:1900`: fo= as
the record has it). RFC 7489 §6.3: "fo:  Failure reporting options (plain-text; OPTIONAL;
default is "0")"; §6.4: `dmarc-fo = "fo" *WSP "=" *WSP ( "0" / "1" / "d" / "s" ) *(*WSP ":"
*WSP ( "0" / "1" / "d" / "s" ))`; §6.3: "Syntax errors in the remainder of the record SHOULD be
discarded in favor of default values (if any) or ignored outright" - either way fo=0. Under
"v=DMARC1; p=none; ruf=mailto:ruf@policy.test; fo=ds" - "d" and "s" without the colon -, fo=2 or
fo=x, a message that fails DMARC gets no failure report: the domain owner who asked for reports
at ruf= receives none. Tests (`DmarcReportTests.FailureOptions`, the evaluation by
`DNSVerifier`): `A_fo_outside_its_syntax_is_the_default` - fo=ds, fo=2, fo=x; guard:
`A_fo_is_read_as_RFC_7489_writes_it` - fo=0 and fo=1 report the DMARC failure, fo=d and fo=d:s
nothing of an unsigned message whose SPF is none.

Fixed: the record parser discards a fo= outside dmarc-fo (`DNSVerifier.IsFailureOptions`), and
`RequestedFailureReports` takes one it is handed as "0" - the DMARC failure is reported.

### R-20
**Closed** in [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) (`200a4ac3`). **The reporting period of an aggregate report was not on hour boundaries**
(`Reporting/DmarcAggregator.cs:116`: a domain's window begins when its first message is recorded;
`:197`, `:218`, `:231`: it ends, and the next begins, when the reports are drained;
`Reporting/DmarcReportService.cs:80`: that is an interval after the service started). RFC 7489
§7.2: "Aggregate reports are most useful when they all cover a common time period." - "Report
generators SHOULD, wherever possible, adhere to hour boundaries for the reporting period they are
using." - "For example, starting a per-day report at 00:00; starting per-hour reports at 00:00,
01:00, 02:00; etc." Two messages kept in the state file since yesterday 00:00 UTC, as a restart
finds them, are reported for `2026-12-05 00:00:00Z .. 2026-12-06 13:54:17Z` - up to the second
the report is sent; in service, a day from whenever the server started to the same time the next
day - a domain owner cannot lay it beside another receiver's report. Test
(`DmarcReportTests.Period`): `The_reporting_period_of_an_aggregate_report_is_on_hour_boundaries`
- the report for the messages kept since yesterday 00:00 UTC begins and ends on the hour, and
ends no later than it is sent; guard (reports sent at once for messages just recorded):
`The_reporting_period_of_an_aggregate_report_is_no_time_to_come`.

Fixed: a window of `DmarcAggregator` is one reporting period of one domain - whole hours, an
hour at least, counted from 00:00 UTC; a day by default, the server's `DmarcReportInterval` when
the server builds it. The scheduled run sends the periods that are over; a report asked for at
once ends then, and the rest of the period goes on in a window of its own.

The hundred and eighth round's tests send the message over the wire (`ReportedMessageTests`): the failure
report is the one the server queues, the aggregate report the one `DmarcReportService` makes of the
evaluation the server hands to its storage. Whether a failure report arrives is asked of the relay
(`OutboundClientTests.FailureReports.cs`).

### R-21
**Closed** in [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) (`3bda8c29`).
**A character XML has no place for takes the whole aggregate report with it**
(`Reporting/DmarcReportXml.cs:81`, `:116`: the d= and s= of every signature go into the document as they
are, and `XmlWriter` throws; `Reporting/DmarcReportService.cs:113`: the exception is logged, and the
report, drained already, is gone; `DNSVerifications/DNSVerifier.cs:1182`: a signature is among those
evaluated whatever its d= and s= are). RFC 7489 §7.2.1: "An attempt MUST be made to deliver an aggregate
report to every remaining URI, up to the Receiver's limits on supported URIs." XML 1.0 §2.2 has no place
in a document for most control characters, nor for U+FFFE and U+FFFF, not as a character reference
either. The signature need not hold, and no key is needed to write it: one message in the name of the
domain, with `s=s<U+0001>1`, and the domain owner learns nothing of that day's messages - not of the
forged ones either, which is what the report is for. Test:
`A_signature_XML_has_no_place_for_does_not_take_the_aggregate_report_with_it`, four cases. Guard:
`A_signature_XML_has_a_place_for_is_in_the_aggregate_report`, three cases - letters, the characters of
XML's markup, a U-label.

Fixed: in every value of the report a character XML has no place for is U+FFFD (`DmarcReportXml.Text`).

### R-22
**Closed** in [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) (`3bda8c29`).
**8-bit data in a part of the failure report that says it is 7-bit** (`Reporting/ArfReport.cs:161`:
the text/rfc822-headers part has no Content-Transfer-Encoding, whatever is in it; `:90`: nor has the
feedback part, and the d=, i= and s= of a signature go into it as they are). RFC 2045 §6.2: "Labelling
unencoded data containing 8bit characters as "7bit" is not allowed", and §6.1 has a part without the field
labelled so. RFC 5965 §7.1, of message/feedback-report: ""7bit" encoding is sufficient and MUST be used".
A Subject in raw UTF-8 is common in the mail these reports are about; U-labels in d= are what RFC 8616 §5
asks for in an internationalized message. The relay sends the report with BODY=8BITMIME where it can, and
to a server without 8BITMIME not at all: "554 5.6.3 ... does not offer 8BITMIME, and the message has 8-bit
content" - what D-23 was for the DSN. RFC 6522 §4: such headers "MAY be encoded with quoted-printable".
Tests: `The_header_in_a_failure_report_is_not_8_bit_data_labelled_7bit`,
`The_feedback_part_of_a_failure_report_is_7_bit`, and a case of
`A_failure_report_reaches_the_server_of_its_ruf_address`. Guards:
`A_7_bit_header_is_in_the_failure_report_as_it_was`, two cases of the last one.

Fixed: the header block is quoted-printable where it is no 7-bit data, and otherwise as it was. The feedback
part has domains in A-labels, and any other character outside US-ASCII as `\x{HEXPOINT}`, the form RFC 6533 §3
has for addresses - the RFCs of the feedback report name none.

### R-23
**Closed** in [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) (`3bda8c29`).
**A line of more than 998 octets in the failure report** (`Reporting/ArfReport.cs:162`: the header
of the reported message is copied line by line). RFC 5322 §2.1.1: "Each line of characters MUST be no more
than 998 characters". The server takes longer lines from others, up to its `MaxTextLineLength`, but the
report is a message of its own - and one its own relay hands to no server that does not offer BINARYMIME
with CHUNKING, which most do not: whoever writes a header line of 999 octets into a forged message keeps
the failure report on it from the domain owner. Test:
`A_failure_report_has_no_line_of_more_than_998_octets`, and a case of
`A_failure_report_reaches_the_server_of_its_ruf_address`. Guard:
`A_header_line_of_998_octets_is_in_the_failure_report_as_it_was`.

Fixed: a header block with such a line is quoted-printable. In the feedback part, where a line is folded at
white space only, a word of more than 450 characters is cut and ends in `...`.

### R-24
**Closed** in [Vanaheimr/Hermod#587](https://github.com/Vanaheimr/Hermod/pull/587) (`3bda8c29`).
**The header in the failure report is not the header of the message** (`SMTPSession.cs:1732`: it is
taken from the message read as UTF-8). RFC 6591 §3.1, of the third part: it "contains a copy of the entire
header block from the original message". Of a Subject in ISO 8859-1, `47 72 FC DF 65`, the report has
`47 72 EF BF BD EF BF BD 65`: two octets are gone, and which they were, the domain owner cannot find out -
nor, with them, why the signature over that field failed. Test:
`The_header_in_a_failure_report_has_the_octets_of_the_message`. Guard:
`A_UTF_8_header_in_a_failure_report_has_the_octets_of_the_message`.

Fixed: the header block is taken from the octets that arrived (`SendForensicAsync` and `ArfReport.Build` take
it as `Byte[]`).

The hundred and ninth round asks for the failure report over the wire
(`InternationalizedHostnameMessageTests`), and for the aggregate report of a `DmarcReportService` with the
options `SMTPServer` sets from its `Hostname` (`DmarcReportTests.OwnName.cs`).

### R-25
**Closed** in [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) (`22a63976`).
**The DMARC reports of a server named in U-labels are internationalized messages**
(`SMTPServer.cs:149` to `:163`: address and domain of the reports are made of `ServerConfig.Hostname` as it
is, when no `DmarcReportEmail` is set; `Reporting/DmarcReportService.cs:212`, `:222`, `:228`, `:232`, `:235`:
MAIL FROM, filename, From, Subject and Message-ID have them). RFC 6531 §3.2: to a server that does not offer
SMTPUTF8, the client "MUST NOT transmit an internationalized email address and MUST NOT transmit a mail
message containing internationalized mail headers": no such server gets a report, aggregate or failure, as
with D-27. RFC 7489 §7.2.1: "An attempt MUST be made to deliver an aggregate report to every remaining URI",
and the domain owner did not choose the name of the reporter. The Authentication-Results of the failure
report names the server `mx.b\x{FC}cher.test` (`SMTPSession.cs:1733`): the feedback part is 7-bit since
R-22, but that is no domain name. Tests: `An_aggregate_report_names_its_server_in_A_labels`, five cases,
`A_failure_report_names_its_server_in_A_labels`, four cases. Guards: the five other cases of the first one -
the server named in A-labels.

Fixed: both report services have their sender's address and domain in A-labels, and a name beside the address
that is not ASCII in encoded words (`ReportSender`); the Authentication-Results of the failure report has the
name the server uses in its trace fields.

The hundred and tenth round asks the `DmarcReportService` directly (`DmarcReportTests.Destinations.cs`), and
the relay whether the report arrives (`OutboundClientTests.FailureReports.cs`). The addresses in rua and ruf
"still have to be conventional addresses, not internationalized addresses" (RFC 8616 §6) - and a mailto URI
is ASCII: RFC 6068 §2 has "Percent-encoding can be used in the <domain> part of an <addr-spec> in order to
denote an internationalized domain name", `mailto:dmarc@b%C3%BCcher.test`.

### R-26
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**A DMARC report goes to an internationalized domain in U-labels** (`MailtoUri.cs:98`: the address
percent-decoded, and no more; `Reporting/DmarcReportService.cs:183`, `:216`, `:232`, `Reporting/ArfReport.cs:95`:
To and RCPT TO of the report have it so). RFC 6068 §2: "When the internationalized domain name is used to
compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA)
encoding [RFC5891] where appropriate". The report is an internationalized message for an internationalized
address then, and the relay hands it to no server that does not offer SMTPUTF8: "553 5.6.7 ... does not offer
SMTPUTF8, which the message needs", for an address the domain owner wrote in ASCII. Tests:
`A_report_goes_to_an_internationalized_domain_in_A_labels`, four cases - aggregate and failure report, RCPT TO
and To -, and `A failure report reaches the server of its ruf address`, one case. Guards: the domain in
A-labels in the URI, the other cases of both.

Fixed: `MailtoUri.Addresses` has the domain in A-labels, and so have RCPT TO and To.

### R-27
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**The consent of an internationalized destination is not found**
(`Reporting/DmarcReportService.cs:491`, `DNSVerifications/DNSVerifier.cs:1860`: the host of the address as it
is in `<policy domain>._report._dmarc.<host>`; `DmarcReportService.cs:513`: the host of an overriding URI
compared as text). RFC 8616 §6: "Section 7.1 of [RFC7489] is similarly updated to say that all U-labels in
domains being handled are converted to A-labels before further processing". The record is in the DNS under the
A-labels; asked for with U-labels it is none, and "the URI MUST be ignored": a destination that did publish
its consent gets no report. A rua in the consent that names the same host in the other form is taken for one
on another host, and neither address is used. Tests: `The_consent_of_a_destination_is_found_under_its_A_labels`,
two cases, `The_destinations_own_rua_may_name_its_host_in_either_form`, one case. Guards: the same with
A-labels; `A_domains_own_address_needs_no_consent`, in either form - the comparison of the Organizational
Domains takes both already -, and `An_internationalized_destination_without_consent_gets_no_report`.

Fixed: both domains are converted to A-labels before the consent is asked for, and the hosts are compared so.

### R-28
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**Two mailboxes get one report, and one mailbox gets two**
(`Reporting/DmarcReportService.cs:525`: `DistinctBy` the address, without regard to case). RFC 7489 §7.2.1: "An
attempt MUST be made to deliver an aggregate report to every remaining URI"; RFC 5321 §2.4: "The local-part of
a mailbox MUST BE treated as case sensitive" - of `mailto:DMARC@policy.test,mailto:dmarc@policy.test` the
second gets nothing. E-41 was the same in an answer. And `dmarc@b%C3%BCcher.test` and
`dmarc@xn--bcher-kva.test` are one mailbox (RFC 5890 §2.3.2.4), which gets the report twice - no requirement
of RFC 7489. Tests: `A report goes to each mailbox of rua`, one case,
`A_mailbox_named_in_both_forms_gets_one_report`. Guards: an address twice, a domain in another case, two
addresses. TLS reports take the case of a local-part into account already (`Reporting/TlsRptResolver.cs:134`).

Fixed: who is one mailbox is asked of `Idna.MailboxKey` - the local-part with its case, the domain in A-labels.

### R-29
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**The error report has all its destinations in one line** (`Reporting/DmarcReportService.cs:197`:
`String.Join(", ", ...)`). RFC 7489 §7.2.2: Submitting-URI has "The URI(s) to which the Mail Receiver tried,
but failed, to submit the report". RFC 5322 §2.1.1: "Each line of characters MUST be no more than 998
characters" - 20 destinations of 55 characters are 1154. Such a line needs BINARYMIME, and the relay hands the
report to no server without it (R-23). Test: `An_error_report_has_no_line_of_more_than_998_characters`, 20
destinations. Guards: two destinations, and `An_error_report_has_the_fields_it_needs`, six cases - the fields
of §7.2.2, which no test asked for until now.

The error report is one of RFC 7489. RFC 9990 has none, as it has no size a report could exceed
([R-33](#r-33)): these tests went when the report did.

Fixed: Submitting-URI was folded, one URI a line. With RFC 9990 the error report is gone
([Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594)), and the eight tests of this finding
with it.

### R-30
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**The XML is the one of RFC 7489 Appendix C** (`Reporting/DmarcReportXml.cs:61`, a feedback without a
namespace; `:58`, a pct, which the schema does not have; `:90`, a scope "helo", and "The only valid value for
the "scope" element is "mfrom""). RFC 9990 §3.1.1.1: the root element is "feedback", "with its XML namespace set
to the DMARC namespace", and §3.1.1: "If a document does not match the specified format, the document evaluator
SHOULD discard the report." Test: `An_aggregate_report_is_valid_by_the_schema_of_RFC_9990`, five messages,
validated against Appendix A (`rfc9990.xsd`). Guard: `The_sample_report_of_RFC_9990_is_valid`, and is not
without its namespace or with a pct.

Fixed: the XML is that of RFC 9990 Appendix A, in its namespace, without a pct and with the scope "mfrom" alone.
`DmarcReportReader` reads the reports of both RFCs.

### R-31
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**t=y is not known** ([V-48](#v-48)), **and the reason for pct= is "sampled_out"**
(`Reporting/DmarcAggregator.cs:190`), which RFC 9990 has no more. §3.1.1.9: "If alignment fails and the policy
applied does not match the DMARC Policy Domain's configured policy, the "reason" element MUST be included";
§3.1.6: "policy_test_mode". Test: `A_policy_in_test_mode_is_the_reason_of_the_disposition`, two of four cases.
Guards: p=none with t=y, and a policy applied as it is.

Fixed: the reason is "policy_test_mode". "sampled_out" is gone.

### R-32
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**policy_published has the tags of RFC 7489, and the disposition is none, quarantine or reject**
(`Reporting/DmarcReportXml.cs:58`, `Reporting/DmarcAggregator.cs:372`, `:154`). No requirement, but for the
last: RFC 9990 §3.1.1.5 has np, testing and discovery_method, each OPTIONAL; Appendix A of the disposition
"pass": "No action, passing DMARC w/enforcing policy". RFC 9989 §4.7 of fo=: "This tag's content MUST be ignored
if a "ruf" tag (below) is not also specified". Tests: `The_policy_published_has_the_tags_of_RFC_9989`, four
cases, `The_disposition_of_a_message_that_passes_an_enforcing_policy_is_pass`, two of three,
`An_fo_without_a_ruf_is_the_default`, one of three.

Fixed: policy_published has np, testing and discovery_method, a message that passes an enforcing policy the
disposition "pass", and an fo= without a ruf= is the default.

### R-33
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**The size is honoured, as RFC 7489 §7.2.1 had it** (`Reporting/DmarcReportService.cs:143`;
[R-2](#r-2)). RFC 9989 §4.8: "Obsolete syntax, reporters should ignore the obs-dmarc-report-size if it is found
in a DMARC Policy Record", and RFC 9990 §3.5: "An attempt MUST be made to deliver an aggregate report to every
remaining URI". The error report of RFC 7489 §7.2.2 is gone as well. Test:
`A_size_behind_a_report_address_is_ignored`, two of four cases. Guards: a size that is large enough, and none.

Fixed: the size behind an address is passed over, and the error report is gone.

### R-34
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**Whose consent is needed is asked of the Public Suffix List**
(`DNSVerifications/DNSVerifier.cs:1856`). RFC 9990 §4 has the destination verified when "the Organizational
Domain at which that record was discovered is not identical to the Organizational Domain of the host part" of
the address, RFC 9991 §5 the same of ruf - and the Organizational Domain is the one of the walk ([V-46](#v-46)).
It is the check that keeps somebody from having the reports of a flood of forged mail sent to a third party.
Test: `A_report_to_another_customer_of_a_registry_needs_its_consent`, aggregate and failure reports. Guard:
`A_report_within_the_Organizational_Domain_needs_no_consent`.

Fixed: the Organizational Domains are those of the walk. One the DNS did not tell needs the consent, too.

### R-35
**Closed** in [Vanaheimr/Hermod#594](https://github.com/Vanaheimr/Hermod/pull/594) (`c1f2664e`).
**psd=y is not known** (`Reporting/DmarcReportService.cs:312`, where nothing asks for it). RFC 9991
§2: "Report generators MUST NOT consider "ruf" tags in DMARC Policy Records that have a "psd=y" tag, unless
there are specific agreements between the interested parties." A failure report has the header fields of the
message in it, addresses and subject. Test: `The_ruf_of_a_public_suffix_gets_no_failure_report`. Guards: psd=n,
and no psd.

Fixed: where the record has psd=y, no failure report is sent.

### R-36
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The address is written as .NET writes it** (`Reporting/DmarcAggregator.cs:162`): fe80::1%3. RFC 9990
§3.1.1.8 has source_ip as "IPv4address or IPv6address as defined in Section 3.2.2 of [RFC3986]", and neither has
a zone. A report with one such row is not valid against the schema. The Received field has the zone in its
address literal, too (RFC 5321 §4.1.3) - seen by hand, no test. Test:
`The_source_ip_of_an_aggregate_report_is_an_address`, one of its four cases.

Fixed: the address is written without its zone, and so is the address literal of the Received field.

### R-37
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**A consent that could not be looked up is none** (`DNSVerifications/DNSVerifier.cs:2052`), and a
report the queue cannot take is not kept (`Reporting/DmarcReportService.cs:139`). RFC 9990 §4, step 5, of a
temporary DNS error: "the Mail Receiver MAY elect to temporarily fail the delivery so the verification test can
be repeated later" - a MAY; §3.5: "An attempt MUST be made to deliver an aggregate report to every remaining
URI". Tests: `A_consent_that_could_not_be_looked_up_is_asked_for_again`, two cases,
`A_report_the_queue_could_not_take_is_sent_with_the_next_ones`. Guards: a consent that is refused,
`A_report_that_was_sent_is_not_sent_again`.

Fixed: the report waits for those it could not be sent to, for 24 hours after its period, and goes with the next
ones. It is not sent again to those that have it.

## TLS reporting

RFC 8460 as `TlsRptReportService` reports (`TlsRptTests`, through the service directly;
the outbound client feeds it the same events) and as `SMTPOutboundClient` records
sessions (`OutboundClientTests.TlsRpt.cs`). Covered without a finding: the report goes
to the record's mailto address, with https URIs and unknown fields beside it; no record,
no report; the mail is multipart/report; report-type="tlsrpt" with an
application/tlsrpt+gzip part, TLS-Report-Domain and TLS-Report-Submitter, the subject of
§5.3 and the filename of §5.1; the JSON has the fields of §4.4 with RFC 3339 dates and
the counts; under an enforced MTA-STS policy an untrusted certificate is a reported
failure, and the delivery waits.

### T-1
**Closed** in [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) (`88f26f73`).
**A domain without exactly one valid record still got reports**
(`Reporting/TlsRptResolver.cs:77`, the first record that contains "v=TLSRPTv1" in any
case, and `:107`): two records, `rua=...; v=TLSRPTv1`, or `v=tlsrptv1` each name a
destination. RFC 8460 §3: "records that do not begin with "v=TLSRPTv1;" are discarded"
(`%s`, case-sensitive), and "If the number of resulting records is not one, senders MUST
assume the recipient domain does not implement TLSRPT". Tests:
`A_domain_without_exactly_one_valid_record_gets_no_report`, three cases.

Fixed: only records that begin with `v=TLSRPTv1` and `;`, whitespace before the `;`
allowed, count, and only if exactly one does; `rua=` must be lower case.

### T-2
**Closed** in [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) (`7807bf38`).
**No policy-string in the JSON** (`Reporting/TlsRptReportJson.cs:66` to `:74`):
policy-type, mx-host and policy-domain only. RFC 8460 §4.4 lists policy-type,
policy-string, policy-domain and mx-host for the policy object, none marked optional;
policy-string is the policy applied, as a JSON array of strings - the receiver sees
which policy version the sender had. Test: `Each_policy_says_which_policy_was_applied`.

Fixed: every policy has `policy-string`: the lines of the MTA-STS policy, the TLSA
records as "usage selector matching HEX", or an empty array for no-policy-found.
Policies with different strings are reported in separate blocks; state files from before
load as they did.

### T-3
**Closed** in [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) (`28252dc9`).
**In MTA-STS testing mode a failed policy was reported as a success**
(`SMTPOutboundClient.cs:445`, `validateStrict = mustEnforceTls || ...`, and `:490`,
`RecordTls(true, null)`): testing mode delivers over TLS whatever the certificate - as
it should - and then records the session as one that went well. RFC 8461 §5: in
testing mode "Sending MTAs that also implement the TLSRPT specification [RFC8460] send
a report indicating policy application failures"; testing mode is there for that
report. Test: `In_testing_mode_an_untrusted_certificate_is_reported_as_a_failure`.

Fixed: delivery is unchanged; the report records `certificate-expired`,
`certificate-host-mismatch`, `certificate-not-trusted`, `starttls-not-supported`, or
`validation-failure` for an MX host the policy does not name. In testing mode STARTTLS
is tried even with `PreferStartTls` off, and under enforce the failure, too, says what
failed.

### T-4
**Closed** in [Vanaheimr/Hermod#262](https://github.com/Vanaheimr/Hermod/pull/262) (`4430e687`).
**Through a smart host the session was reported to the recipient's domain**
(`SMTPOutboundClient.cs:223`, `targetDomain` where `TrySendToMxAsync` takes the policy
domain, `:285`): the MTA-STS policy is the smart host's (`:136`, RFC 8461 §3.4), the
event names the recipient's domain - whose rua then receives a report on a policy it did
not publish. RFC 8460 §4.4: policy-domain is "The Policy Domain against which the
MTA-STS or DANE policy is defined". Test:
`Through_a_smart_host_the_session_is_reported_to_the_smart_hosts_domain`.

Fixed: `TrySendToMxAsync` takes the next-hop domain, for the DANE reference identifiers,
and the policy domain, for TLS-RPT, separately.

### T-5
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **A line break in an rua URI went into the report's header and its recipient**
(`Reporting/TlsRptResolver.cs:130`: the address of a mailto URI is what follows "mailto:",
as it stands; `TlsRptReportService.cs:136`: it is the recipient of the report, `:159`: its
To field). RFC 8460 §3: `tlsrpt-uri = URI`, "imported from [RFC3986]", which has no CR and
no LF; RFC 5322 §2.2: "A field body MUST NOT include CR and LF except when used in
'folding' and 'unfolding'". The TLSRPT record is the recipient domain's to publish:
`rua=mailto:tlsrpt@policy.test<CR><LF>Bcc: victim@policy.test` makes a Bcc field of the
report, and a recipient with a line break in it, which the relay writes into RCPT TO as it
is (`SMTPOutboundClient.cs:889`), a command of its own after it. Tests:
`A_line_break_in_an_rua_URI_makes_no_recipient_and_no_header_field` - CR LF, LF.

Fixed: as R-8 - the resolver reads an rua URI with `MailtoUri.Addresses`, and one with a
line break in it names no recipient.

### T-6
**Closed** in [Vanaheimr/Hermod#316](https://github.com/Vanaheimr/Hermod/pull/316) (`d8df40e6`). **A mailto URI was taken for an address** (`Reporting/TlsRptResolver.cs:130`).
RFC 8460 §3: "In the case of "mailto", reports should be submitted to the specified email
address [RFC6068]", and of a tlsrpt-uri: "commas (ASCII 0x2C), exclamation points (ASCII
0x21), and semicolons (ASCII 0x3B) MUST be encoded"; RFC 6068 §2 as in R-9.
`mailto:tls%21reports@policy.test` - the report went to "tls%21reports@policy.test";
`mailto:tlsrpt@policy.test?subject=TLS%20report` - to
"tlsrpt@policy.test?subject=TLS%20report". Tests:
`A_report_goes_to_the_address_its_rua_URI_names`, two cases.

Fixed: as R-9 - percent-decoded, its header fields no part of the address, and one address
named twice reported to once.

The thirty-sixth round's tests (`OutboundClientTests.TlsRptReports.cs`) send through the smart
host "localhost", whose MTA-STS policy the test announces and serves, or whose DANE TLSA record
it signs; a report is queued by `TlsRptReportService` and delivered by the `QueueProcessor`, as
any other message. Covered without a finding: a message that is no report waits for a next hop
whose TLS fails its MTA-STS policy or its TLSA records, and without an MTA-STS record a session
is a success under "no-policy-found".

### T-7
**Closed** in [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) (`1823f7af`). **A TLS report sent by SMTP honored MTA-STS and DANE failures**
(`Reporting/TlsRptReportService.cs:132`, `SMTPOutboundClient.cs:163`). RFC 8460 §5.3: "Note
that, when sending failure reports via SMTP, Sending MTAs MUST NOT honor MTA-STS or DANE TLSA
failures." The report is queued as any other message, and delivered as one: under the
recipient's enforce policy with a certificate nobody vouches for, and with a DANE-EE record of
another certificate, the first attempt was deferred - the report about failed TLS sessions waits
for the very TLS that fails, and a domain whose TLS is broken learns of it last. Hermod has the
means to set the policies aside - a message with "TLS-Required: No" (RFC 8689 §3) has them set
aside (`SMTPOutboundClient.cs:150`) - but not for its reports. Test:
`A_TLS_report_does_not_honor_a_TLS_policy_failure`, MTA-STS and DANE; guard:
`A_message_that_is_no_TLS_report_honors_a_TLS_policy_failure`, the same two.

Fixed: the report mail carries "TLS-Required: No" (RFC 8689 §3), so that the outbound client -
and every MTA on the way that knows the field - sets MTA-STS and DANE aside for it; STARTTLS is
still negotiated where it is offered.

### T-8
**Closed** in [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) (`1823f7af`). **An MTA-STS policy that could not be fetched or was not valid was not reported**
(`MtaStsResolver.cs:148`, `SMTPOutboundClient.cs:595`). RFC 8460 §4.3.2.2:
"sts-policy-fetch-error: This indicates a failure to retrieve an MTA-STS policy, for example,
because the policy host is unreachable"; "sts-policy-invalid: This indicates a validation error
for the overall MTA-STS Policy." When the TXT record announces a policy that cannot be had, the
resolver answers as if there were none, and the session is recorded as a success under
"no-policy-found" - the policy domain is told that it has no policy, and that all went well,
when its policy host answers 500 or 404, and when its policy has no max_age. Test:
`An_MTA_STS_policy_that_could_not_be_had_is_reported`, three cases; guard:
`Without_an_MTA_STS_record_a_session_is_reported_under_no_policy_found`.

Fixed: the resolver says why a policy could not be had - sts-policy-fetch-error for no 200, a
redirect, an unreachable host; sts-webpki-invalid for a TLS handshake with the policy host that
failed; sts-policy-invalid for a policy that is not text/plain or not valid - and the session
is recorded under "sts" as a failure of that type. The policy applies as none, as before.

### T-9
**Closed** in [Vanaheimr/Hermod#366](https://github.com/Vanaheimr/Hermod/pull/366) (`1823f7af`). **A failure reported as certificate-not-trusted or validation-failure had no
failure-reason-code** (`Reporting/TlsRptReportJson.cs:94` to `:98`, `Reporting/TlsRptEvent.cs:51`).
RFC 8460 §4.3.1 of certificate-not-trusted and of validation-failure: "When using this
declaration, the reporting MTA SHOULD utilize the "failure-reason-code" to provide more
information to the receiving entity"; §4.3.3: "the reporter SHOULD also use
"failure-reason-code" to give some feedback". A session event carries the result type and
nothing more, and the JSON has no failure-reason-code: neither for a certificate nobody vouches
for under an enforce policy, nor for an MX host a testing policy does not name. Test:
`A_failure_of_a_general_result_type_has_a_failure_reason_code`, the two.

Fixed: a session event has a failure-reason-code, kept apart in the aggregate and written to
the JSON - the status of the certificate chain, a certificate no TLSA record matches, an MX
host the policy does not name, what went wrong with a policy that could not be had.

### T-10
**Closed** in [Vanaheimr/Hermod#376](https://github.com/Vanaheimr/Hermod/pull/376) (`80cc4873`). **A policy fetch that failed while a cached policy applied was not reported**
(`MtaStsResolver.cs:167`: the cached policy is returned, and the failure is forgotten;
`SMTPOutboundClient.cs:654`: a failure is reported only for a policy that could not be had and
has no cached one). RFC 8461 §6: "senders that also implement TLSRPT SHOULD treat the following
events as reportable failures: ... Policy fetch failures of any kind when a valid policy exists
in the policy cache, except if that policy's mode is "none""; RFC 8460 §4.3.2.2:
"sts-policy-fetch-error". The TXT record announced a new id, its policy host answered 500, and
the cached enforce or testing policy applied: the session was reported as a success under it,
and the policy domain learned nothing of a policy it published and no sender could fetch. Test:
`A_policy_fetch_that_fails_while_a_cached_policy_applies_is_reported`, enforce and testing;
guard: a cached policy of mode none.

Fixed: when a new id, or the refresh of M-9, cannot be had, the cached policy that applies
carries why; a session under it that succeeded is reported as that failure -
`sts-policy-fetch-error`, `HTTP 500` - with the cached policy as the policy-string. What failed
in the session itself comes first; a cached policy of mode none says nothing.

### T-11
**Closed** in [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) (`200a4ac3`). **A secure TLSA RRset none of whose records was usable was reported as a success under
no-policy-found** (`SMTPOutboundClient.cs:551`: DANE is active only with a usable record -
`DaneResult.cs:45`; `:679` to `:683`: without it the session is reported under no-policy-found,
or the MTA-STS policy; `:786`: the certificate is not looked at). RFC 8460 §4.3.2.1:
"tlsa-invalid: This indicates a validation error in the TLSA record associated with a DANE
policy. None of the records in the RRset were found to be valid." RFC 7672 §3.1.3: PKIX-TA(0) and
PKIX-EE(1) are not for SMTP - the client delivers over TLS, unauthenticated (§2.2), as N-4 has
it. The next hop "localhost", whose signed zone has a TLSA record PKIX-TA(0) or PKIX-EE(1) of the
server's own certificate, is reported as `(NoPolicyFound, success)`: the domain owner who
published TLSA records that no sender can use learns from the report that all is well, and that
it has no policy. Test (`OutboundClientTests.TlsRptDane`):
`A_secure_TLSA_RRset_with_no_usable_record_is_reported_as_tlsa_invalid` - PKIX-TA(0), PKIX-EE(1);
guards: `A_usable_TLSA_record_that_holds_is_reported_as_a_success_under_tlsa`,
`A_usable_TLSA_record_that_does_not_hold_is_reported_as_a_failure_under_tlsa` - DANE-EE(3).

Fixed: a secure TLSA RRset with no usable record is a `tlsa-invalid` failure under policy-type
`tlsa`, its policy-string the RRset, its failure-reason-code "none of the N TLSA record(s) is
usable for SMTP" - unless an MTA-STS policy applies, and with what failed in the session itself
first.

### T-12
**Closed** in [Vanaheimr/Hermod#424](https://github.com/Vanaheimr/Hermod/pull/424) (`200a4ac3`). **A TLS report covered the time since the last one, not a full UTC day**
(`Reporting/TlsRptAggregator.cs:113`: a domain's window begins when its first session is recorded;
`:166`, `:192`, `:195`: it ends, and the next begins, when the reports are generated;
`Reporting/TlsRptReportService.cs:77`: that is an interval after the service started). RFC 8460
§4.1: "The report SHOULD cover a full day, from 00:00-24:00 UTC."; §4.4, of the date-range: "The
report should be for a full UTC day, 00:00-24:00." Two sessions kept in the state file since
yesterday 00:00 UTC, as a restart finds them, are reported for `2026-12-05T00:00:00Z ..
2026-12-06T13:54:18Z` - up to the second the report is generated; in service, a day from
whenever the server started, so the reports of two senders to one domain cover different days.
Test (`TlsRptTests.TimeFrame`): `The_TLS_report_of_a_day_that_is_over_covers_that_full_UTC_day` -
the sessions kept since yesterday 00:00 UTC are reported for yesterday, 00:00 to 24:00 UTC;
guard (reports generated at once for sessions just recorded):
`A_TLS_report_covers_no_time_to_come`.

Fixed: a window of `TlsRptAggregator` is one UTC day of one domain. The scheduled run sends the
days that are over, 00:00 to 24:00 UTC; a report asked for at once ends then, and the rest of
the day goes on in a window of its own. A state file of one window per domain, as kept so far,
is read into the day its window began on.

### T-13
**Closed** in [Vanaheimr/Hermod#567](https://github.com/Vanaheimr/Hermod/pull/567) (`8304b7f7`).
**A failed TLS handshake is reported as a certificate that is not trusted, or not at all**
(`SMTPOutboundClient.cs:901`: `certificate-not-trusted` when the check of the certificate found nothing -
also when none came; an `IOException` from the handshake records no event). RFC 8460 §4.4:
"total-failure-session-count" is the count "of failures to negotiate a TLS-enabled connection to the
receiving site"; §4.3.3: "When a negotiation failure cannot be categorized into one of the "Negotiation
Failures" stated above, the reporter SHOULD use the "validation-failure" category." A domain whose server
has no cipher suite in common with the relay is told to look at its certificate; one whose server closes
the connection in the handshake is told nothing - its report has no failed session. Test:
`A_failed_TLS_handshake_is_reported_as_a_validation_failure`, three cases under a policy in enforce mode - a
fatal alert, an answer that is no TLS, a connection closed. That a certificate which is not trusted is
reported as one is tested with T-9.

Fixed: such a failure is reported as `validation-failure`, with what the handshake said as its reason, and
a closed connection is reported as well.

The hundred and seventh round's tests (`OutboundClientTests.TlsRptSessions.cs`) send through the smart
host "localhost", as those of T-7 to T-10 do; a report is queued by `TlsRptReportService` and delivered by
the `QueueProcessor`.

### T-14
**Closed** in [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) (`2492e1aa`).
**The session a TLS report was delivered by is counted in the next one**
(`SMTPOutboundClient.cs:743`: `RecordTls` records every session, whatever the message). RFC 8460 §3: "When
sending failure reports via SMTP, Sending MTAs MUST deliver reports despite any TLS-related failures and
SHOULD NOT include this SMTP session in the next report." A domain with a TLSRPT record that gets one
message gets a report the next day, which goes to an address of its own as a rule; that session is
reported the day after, and so on: a report a day about nothing but reports, and with a relay on the other
side that does the same, in both directions. Nor does it say what happened: MTA-STS and DANE are set aside
for a report (T-7), and the session is a success under "no-policy-found", for a domain that has a policy.
Test: `The_session_of_a_TLS_report_is_not_in_the_next_one`, two cases. Guards:
`The_cleartext_session_of_a_TLS_report_is_not_in_the_next_one`,
`The_session_of_a_message_that_is_no_TLS_report_is_in_the_next_one`.

Fixed: a queued mail says that it is a TLS report (`QueuedMail.IsTlsReport`), also after a restart, and the
relay records none of its sessions.

### T-15
**Closed** in [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) (`2492e1aa`).
**The DKIM signature of a TLS report does not cover its own header fields**
(`DNSVerifications/DkimConfig.cs:34`: the fields signed by default are from, to, subject, date, message-id,
mime-version and content-type). RFC 8460 §5.3, of TLS-Report-Domain and TLS-Report-Submitter: "These
additional headers SHOULD be included in the DKIM [RFC6376] signature for the message." Whoever passes the
report on can change them, and the signature still verifies. Test:
`The_DKIM_signature_of_a_TLS_report_covers_its_header_fields`. Guard:
`A_TLS_report_has_a_valid_DKIM_signature_of_the_reporting_domain`, without an `l=` tag (§3).

Fixed: `DkimSigner` signs the two fields in a message that has them, whatever `SignedHeaders` names, as it
does with From.

### T-16
**Closed** in [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) (`2492e1aa`).
**The mx-host of an MTA-STS policy is not the policy's**
(`Reporting/TlsRptAggregator.cs:142`, `Reporting/TlsRptReportJson.cs:76`: the hosts the sessions went to).
RFC 8460 §4.4: "In the case where "policy-type" is "sts", it's the pattern of MX hostnames from the
applied policy. It is provided as a JSON array of strings". Of a policy for mx.other.test, which the MX
host localhost fails, the report says that it is one for localhost - and, further down, that localhost is
not named by it. The policy-string has the patterns as well; the two contradict each other. Test:
`The_mx_host_of_a_TLS_report_is_the_pattern_of_the_MTA_STS_policy`, two cases. Guard:
`The_receiving_mx_hostname_of_a_TLS_report_is_the_host_connected_to`.

Fixed: the patterns are taken from the policy-string. Where no policy could be had, mx-host is an empty
array; for the other policy types, of which the RFC says nothing, it still has the hosts.

### T-17
**Closed** in [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) (`2492e1aa`).
**An enforce policy that names none of the MX hosts is not reported**
(`SMTPOutboundClient.cs:316`: the message is deferred before a session, and only a session is recorded).
The mail for the domain waits, and bounces after five days; that the policy is the reason, its TLS report
does not say - it has fewer sessions than before, or there is none. In testing mode the same is reported,
as `validation-failure`. No sentence with a SHOULD asks for this one: RFC 8461 §6 lists the failed fetch
and "a contacted MX", and here none was contacted. But RFC 8460 §1 has the reports cover "policy
validation errors for both DANE [RFC6698] and MTA-STS [RFC8461]", RFC 8461 §6 wants "to ensure that
failures that indicate an active attack are discoverable" - forged MX records are that attack -, and the
pseudocode of its Appendix B reports a host the policy does not match (`E_HOST_MISMATCH`). Not tested: a
host passed over beside one that is named. Test: `An_enforce_policy_that_names_no_MX_host_is_reported`.
Guard: `An_enforce_policy_that_names_the_MX_host_is_reported_as_a_success`.

Fixed: each of the hosts is a `validation-failure`, with the host in the failure-reason-code - in enforce
mode, and in testing mode for a message with REQUIRETLS, which came back unreported. A host passed over beside
one that is named is still not reported.

### T-18
**Closed** in [Vanaheimr/Hermod#585](https://github.com/Vanaheimr/Hermod/pull/585) (`2492e1aa`).
**Without a policy, a next hop without STARTTLS is not reported**
(`SMTPOutboundClient.cs:1042`, `:1065`: `starttls-not-supported` is recorded in testing mode, or where TLS
is enforced). RFC 8460 §4.3.1: "starttls-not-supported: This indicates that the recipient MX did not
support STARTTLS." §1 names what the reports are for: an attacker "deleting parts of the SMTP session
(such as the "250 STARTTLS" response)", which is "not necessarily apparent to the receiving MTA". A domain
with a TLSRPT record and neither MTA-STS nor DANE is told of every session with TLS, and of none without:
its report shows no failure while its mail goes in cleartext. A handshake that fails is reported there
(T-13). Test: `Without_a_policy_a_next_hop_without_STARTTLS_is_reported`, two cases. Guard:
`A_failed_handshake_and_the_session_without_TLS_after_it_are_one_failure`.

Fixed: `starttls-not-supported` is recorded with a policy or without. Not with `PreferStartTls` off, where the
relay does not try TLS.

### T-19
**Closed** in [Vanaheimr/Hermod#590](https://github.com/Vanaheimr/Hermod/pull/590) (`22a63976`).
**A TLS report names its sender in U-labels** (`Reporting/TlsRptReportService.cs:156`, `:165`, `:168`,
`:170`: `options.ReportingDomain` as it is). RFC 8460 §5.1, of the sender in the filename: "In the case of
Internationalized Domain Names [RFC5891], the domain MUST consist of the Punycode-encoded A-labels [RFC3492]
and not the U-labels" - the filename itself is RECOMMENDED. The Subject, TLS-Report-Submitter and the
Message-ID in U-labels make an internationalized message of the report: a server without SMTPUTF8 does not
get it (D-27). The policy domain is in A-labels already. Test: `A_report_names_its_sender_in_A_labels`, four
cases. Guards: its four other cases - the sender configured in A-labels.

Fixed: with R-25, in `ReportSender`.

### T-20
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**A TLS report goes to an internationalized domain in U-labels** (`MailtoUri.cs:98`, as R-26;
`Reporting/TlsRptReportService.cs:141`, `:165`: RCPT TO and To). RFC 8460 §3: "In the case of "mailto", reports
should be submitted to the specified email address [RFC6068]"; RFC 6068 §2: "When the internationalized domain
name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in
Applications (IDNA) encoding [RFC5891] where appropriate". A server without SMTPUTF8 does not get the report.
And an rua that names one mailbox in both forms gets it twice (`Reporting/TlsRptResolver.cs:134`). Tests:
`A_report_goes_to_an_internationalized_domain_in_A_labels`, two cases,
`A TLS report goes to each mailbox of rua`, one case. Guards: the domain in A-labels, an address twice, two
local-parts that differ in case.

Fixed: with R-26, in `MailtoUri.Addresses`, and with R-28, in `Idna.MailboxKey`.

### T-21
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The relay signs when it has a signer, and sends when it has none** (`SMTPOutboundClient.cs:142`).
RFC 8460 §3: "Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature
by the reporting domain. Reports lacking such a signature MUST be ignored by the recipient." A server without a
key for its own name, or with the key of a customer alone, reports day by day into the void, and its log says
the reports were delivered. Test: `A_TLS_report_that_cannot_be_signed_is_not_sent`, two cases. Guard:
`A_TLS_report_that_is_signed_is_sent`, four cases.

Fixed: a TLS report without a DKIM signature of its domain, or of one above it, is not sent: it fails with
5.7.20, and a warning in the log names the key that is missing.

### T-22
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The queue has one time to give up for all** (`RetryCalculator.cs:105`). A SHOULD - RFC 8460 §5.5:
"In the event of a delivery failure, regardless of the delivery method, a sender SHOULD attempt redelivery for
up to 24 hours after the initial attempt." Test: `A_TLS_report_is_tried_for_a_day`. Guards: within the day, and
a message that is no report.

Fixed: `RetryCalculator.GiveUpTimeOf` gives a TLS report a day at most.

### T-23
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The submitter is the reporting domain as it is configured, whatever the contact-info says**
(`Reporting/TlsRptReportService.cs:171`). RFC 8460 §5.3: "The "TLS-Report-Submitter" value MUST match the value
found in the domain [RFC5321] of the "contact-info" from the report body"; §5.1 has the sender in the filename
be that domain as well. Test: `The_submitter_of_a_TLS_report_is_the_domain_of_its_contact_info`, two cases.
Guard: a contact at the server itself.

Fixed: the submitter, and the sender in the filename, is the domain of the contact-info.

### T-24
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The decoder refuses what it does not know, and the report is empty**
(`Reporting/TlsRptIngestor.cs:301`). RFC 2045 §6.8: "All line breaks or other characters not found in Table 1
must be ignored by decoding software". The MIME reader has it right. Test:
`A_report_in_base64_with_other_characters_in_it_is_read`.

Fixed: the report is decoded by the decoder of the MIME reader.

### T-25
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The date is formatted under the current culture** (`Reporting/TlsRptIngestor.cs:481`). No
requirement of an RFC; but the files sort by this name, and a report of 2027 is one of 2570 under th-TH, of 1405
under fa-IR. The names of stored messages (`MailStorage/FileMailStorage.cs:79`) and of the files of the queue
(`FileMailQueue.cs:620`) are made the same way - read, no test. Test:
`The_dates_of_a_report_are_read_under_every_culture`, three of its five cases.

Fixed: these names, and the dates in a report, are of the invariant culture; so are the names of stored messages
and of the files of the queue.

### T-26
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**A lookup that failed counts as a domain without TLSRPT** (`Reporting/TlsRptResolver.cs:86`), for an
hour (`:59`), and the counts were taken out of the aggregator before (`Reporting/TlsRptReportService.cs:90`).
RFC 8460 §3: "If the number of resulting records is not one, senders MUST assume the recipient domain does not
implement TLSRPT" - a lookup that failed has no number of records. §5.5: "a sender SHOULD attempt redelivery for
up to 24 hours after the initial attempt" is said of a report that could not be delivered, and "it is not
required": no MUST is broken. RFC 9990 §4 leaves the same to the sender of a DMARC report. Test:
`A_record_that_could_not_be_looked_up_loses_no_report`, its two cases. Guard:
`What_was_reported_is_not_reported_again`.

Fixed: what was counted goes back into the aggregator, and the record is asked for again at the next look, until 24
hours after the period has ended. A failed lookup is not remembered.

### T-27
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**The server names the versions of TLS and leaves the cipher suites to the platform**
(`SMTPSession.cs:783`), and SChannel has what OpenSSL on Debian leaves out. RFC 9325 §4.1: "Implementations
SHOULD NOT negotiate cipher suites based on RSA key transport"; §4.2, of CBC: "SHOULD NOT be used unless the
encrypt_then_mac extension [RFC7366] is also successfully negotiated". Who gets the key of the certificate one
day reads the passwords of every session recorded before. Both are a SHOULD NOT, and it takes a client that
offers nothing better. .NET has no `CipherSuitesPolicy` on Windows; the suite agreed on can be read after the
handshake. Test: `No_session_with_RSA_key_transport_or_MAC_then_encrypt` - on Linux it passed
before as well. Guards: `No_session_with`, `A_session_with`,
`The_recommended_cipher_suite_comes_before_the_weaker_ones`.

Fixed: the suite is looked at after the handshake, and the session ends before anything is said in it, on every
port with TLS. The submission client does the same ([C-48](#c-48)). The relay does not: the next hop would get the
message in cleartext.

### T-28
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Every address of `rua` has a mail of its own, without a limit**
(`Reporting/TlsRptReportService.cs:156`). RFC 8460 §3 lets a domain name several, and asks nobody whether they
want it. Whoever owns a domain has this server send mail to each address he lists. No requirement. Test:
`A_record_with_many_addresses_gets_a_limited_number_of_reports`, which wants no more than 20; the case of a few
is the guard.

Fixed: the first 20 get it, and the log says how many there were.

### T-29
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**An exception of `EnqueueAsync` ends the report, and its counts are gone**
(`Reporting/TlsRptReportService.cs:165`), where one whose record could not be looked up is put back (`:139`,
[T-26](#t-26)). RFC 8460 §5.5: "a sender SHOULD attempt redelivery for up to 24 hours after the initial
attempt". Test: `A_report_the_queue_could_not_take_is_sent_with_the_next_ones`.

Fixed: when the queue takes none of them, the report is put back, for 24 hours. When one address has it, it is not:
the sessions would be counted twice there.

## Priorities and limits

RFC 6710 MT-PRIORITY on the server (`PriorityTests`), and the connection and recipient
limits (`LimitTests.cs`). Covered without a finding: EHLO announces MT-PRIORITY; -9 to 9
are taken, 10, -10, a word and nothing refused with 501; the relay queue carries the
priority a client that signed in asked for; 100 recipients are taken in one message and
the 101st refused with 452 4.5.3; a connection over the limit per address gets 421 and
is closed.

### Q-1
**Closed** in [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) (`625d1094`).
**Values the grammar does not produce were taken** (`ESMTPParameters.cs:149`,
`Int32.TryParse(value, ...) && priority is >= -9 and <= 9 && value.Length <= 2`): `+3`,
`-0` and `05` are 250. RFC 6710 §7: `priority-value = (["-"] NZDIGIT) / "0"`; §4.1: the
server MUST return an error for a syntactically invalid value. Tests:
`A_value_the_grammar_does_not_produce_is_refused`, three cases.

Fixed: only values the grammar produces are taken; anything else is 501 5.5.4.

### Q-2
**Closed** in [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) (`625d1094`).
**MT-PRIORITY twice was taken** (`ESMTPParameters.cs:95`): a second parameter with
the same value passes. RFC 6710 §4.1: the server MUST return an error "if there is more
than one MT-PRIORITY parameter". Test: `MT_PRIORITY_twice_is_refused`.

Fixed: 501 5.5.4. For other parameters an identical repeat is still tolerated -
CPython's smtplib repeats SMTPUTF8.

### Q-3
**Closed** in [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) (`bc71f855`).
**A client nobody vouched for raised its own priority** (`SMTPSession.cs:725`,
`_mtPriority = MtPriority.ParseFromMailParams(parameters)`, and `:1444`): the value is
kept whoever asks, and goes into the relay queue - whose retries `FileMailQueue` hands out
by it, and on to the next hop.
RFC 6710 §4.1: the server "MUST NOT allow "upgraded" (positive) priorities from
untrusted" senders; it may let them lower their own. It matters where a client may relay
without AUTH. Test: `A_client_nobody_vouches_for_does_not_raise_its_priority`.

Fixed: a session that signed in is trusted, any other is not. A positive priority from
an untrusted client becomes 0, and MAIL answers `250 2.3.6 0 Priority lowered: …`, the
new priority first; such a client may still lower its priority (§4.1 MAY).

### Q-4
**Closed** in [Vanaheimr/Hermod#263](https://github.com/Vanaheimr/Hermod/pull/263) (`bc71f855`).
**No PRIORITY clause in Received** (`SMTPSession.cs:1562`, `BuildReceivedHeaderAsync`):
RFC 6710 §4.1: an MTA SHOULD record the priority in the Received field,
`Pri = CFWS "PRIORITY" FWS priority-value`. Test: `The_Received_field_names_the_priority`.

Fixed: when MAIL carried MT-PRIORITY, Received has `PRIORITY n` after the for-clause,
where RFC 5321 §4.4 places additional clauses; n is the priority the message is relayed
with.

### Q-5
**Closed** in [Vanaheimr/Hermod#475](https://github.com/Vanaheimr/Hermod/pull/475) (`090dfc69`). **A server running under a culture whose minus sign is not the ASCII hyphen-minus
did not read, or did not write, a lowered priority** (`MtPriority.cs:59`, `Parse`:
`SByte.TryParse(value, out var p)`, the number styles and the sign of the current culture,
called at `SMTPSession.cs:858`; `SMTPSession.cs:1981`: `$"\r\n\tPRIORITY {priority}"`, the
priority formatted under the current culture). RFC 6710 §4.1: "If the sending SMTP client
specified the MT-PRIORITY parameter to the MAIL FROM command, then the value of this parameter
is the message priority", and "The server MAY, however, allow an untrusted source to lower its
own message's priorities"; §7: `Pri = CFWS "PRIORITY" FWS priority-value`, `priority-value =
(["-"] NZDIGIT) / "0"`; RFC 5322 §2.2: "A field body may be composed of printable US-ASCII
characters". Under he-IL, fa-IR and ar-SA the negative sign is U+200E or U+061C before the
minus, and `TryParse("-3")` fails: MT-PRIORITY=-3 was taken without an error, and the message
carried priority 0 - "PRIORITY 0" in its Received field. Under sv-SE (U+2212) the priority was
read as -3, and written "PRIORITY −3" with U+2212 - no priority-value, and no US-ASCII.
Tests: `A_lowered_priority_is_read_and_written_under_every_culture` - sv-SE, he-IL, fa-IR,
ar-SA; guard: `A_lowered_priority_is_read_and_written` - invariant, de-DE, en-US.

Fixed: `MtPriority.Parse` reads under the invariant culture, a leading sign and nothing else;
the Received field and the X.3.6 reply write the priority with the new `MtPriority.Format`,
under the invariant culture.

### Q-6
**Closed** in [Vanaheimr/Hermod#475](https://github.com/Vanaheimr/Hermod/pull/475) (`090dfc69`). **The clients wrote a lowered priority with the minus sign of the current culture**
(`MtPriority.cs:81`, `AppendMailFromParam`: `$"{mailFromCommand} MT-PRIORITY={priority}"`, the
priority formatted under the current culture; called by `SMTPOutboundClient.cs:1004` and
`SMTPSubmissionClient/SMTPSubmissionClient.cs:1498`). RFC 6710 §7: `priority-value = (["-"]
NZDIGIT) / "0"`; RFC 5321 §4.1.2: `esmtp-value = 1*(%d33-60 / %d62-126)`, "any CHAR excluding
"=", SP, and control characters"; RFC 6710 §4.1: "If any of the associated <esmtp-value>s (as
defined in Section 4.1.2 of [RFC5321]) are not syntactically valid, [...] the server MUST
return an error". A message of priority -3 went out as `MT-PRIORITY=−3` (U+2212) under sv-SE,
`MT-PRIORITY=\u200E-3` under he-IL, `MT-PRIORITY=\u200E−3` under fa-IR and
`MT-PRIORITY=\u061C-3` under ar-SA: non-ASCII in the MAIL command, which a server that checks
the grammar - Hermod's own (`ESMTPParameters.cs:146`) - refuses, and the message with it.
Tests: `A_lowered_priority_is_written_in_ASCII_under_every_culture` - sv-SE, he-IL, fa-IR,
ar-SA; guard: `A_priority_is_written_as_the_grammar_has_it` - -3 under the invariant culture
and de-DE, 3 under he-IL.

Fixed: `AppendMailFromParam` writes the priority with `MtPriority.Format`, under the invariant
culture - `MT-PRIORITY=-3` with the ASCII hyphen-minus, for both clients.

### Q-7
**Closed** in [Vanaheimr/Hermod#483](https://github.com/Vanaheimr/Hermod/pull/483) (`007e5c8d`). **The reports on a message were queued with priority 0, whatever priority the message
had** (`BounceHandler.cs:273` and `:289`, `EnqueueReportAsync`: the `QueuedMail` of a report
gets no `Priority`, so `QueuedMail.cs:66` makes it 0; `SMTPSession.cs:1702` hands
`SendLocalDeliveryNotificationAsync` no priority either). RFC 6710 §4.6: "An MTA that needs to
generate a delivery report (whether for successful delivery or delayed/failed delivery) for a
message it is processing SHOULD use the priority value of the message as the priority of the
generated delivery report. In particular, this requirement applies to MTAs that also implement
[RFC3461]." A message relayed with `MT-PRIORITY=-3` got its bounce, its "delayed" and its
"relayed" DSN at 0; one stored here with `MT-PRIORITY=-9` and `NOTIFY=SUCCESS` got its
"delivered" DSN at 0; a message queued at 4 got its bounce at 0. The queue orders by priority
(`FileMailQueue.cs:266`), and the report goes to the next hop without MT-PRIORITY - ahead of
mail that waits at a lower priority, behind mail of the priority its message had.
Tests: `A_report_has_the_priority_of_the_message` (OutboundClientTests) - a bounce at -3 and at
4, a "delayed" DSN at -5, a "relayed" DSN at -2; `The_delivered_DSN_has_the_priority_of_the_message`
(PriorityTests) - -3 and -9; guards: `A_report_has_the_priority_of_the_message` - a bounce on a
message without MT-PRIORITY has priority 0;
`The_delivered_DSN_of_a_message_without_a_priority_has_priority_0`.

Fixed: `EnqueueReportAsync` queues a bounce, a "delayed" and a "relayed" DSN with the
priority of the message; `SendLocalDeliveryNotificationAsync` takes a priority, and the session
hands it the one it determined for the message - 0 for a message without MT-PRIORITY.

### Q-8
**Closed** in [Vanaheimr/Hermod#485](https://github.com/Vanaheimr/Hermod/pull/485) (`1e670eda`). **A message of priority 0 was relayed without MT-PRIORITY to a next hop that supports the
extension** (`MtPriority.cs:97`, `AppendMailFromParam`: `remoteSupportsMtPriority && priority !=
Default`, so priority 0 adds no parameter; `SMTPOutboundClient.cs:1004` builds the MAIL command
with it). RFC 6710 §4.2: "An MT-PRIORITY parameter with the value determined by the procedure
from Section 4.1 MUST appear in the MAIL FROM command issued when the message is relayed to an
MTA/MDA (Mail Delivery Agent) that also supports the MT-PRIORITY extension"; §4.1: "By default,
each message has priority 0"; §5: "the SMTP server MUST communicate the priority value as
determined in Section 4.1". A message sent with `MT-PRIORITY=0`, one whose `MT-PRIORITY=5` from a
client that did not sign in the server lowered to 0 (and answered `2.3.6 0`), and one sent
without the parameter went to a next hop that announced MT-PRIORITY as `MAIL FROM:<app@client.example>`
alone. The next hop then determines the priority by its own policy (§4.1, rule 5) - which may
raise what this server lowered.
Tests: `The_MAIL_command_of_a_relayed_message_carries_its_priority` (OutboundClientTests) - three
cases; guards: the same test - a message at -3 and one at 4, as a client that signed in may ask
for, go with `MT-PRIORITY=-3` and `MT-PRIORITY=4`;
`A_message_is_relayed_without_MT_PRIORITY_to_a_next_hop_that_does_not_announce_it` (§4.3).

Fixed: the relay hands `AppendMailFromParam` `relayed: true`, and the priority goes to a next hop
that supports MT-PRIORITY whatever it is, 0 included; the submission client still leaves out 0.

### L-1
**Closed** in [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) (`25b05a7c`).
**100 recipients per session, not per message** (`SMTPSession.cs:770` and `:772`,
`_counters.Recipients >= rateLimitConfig.MaxRcptPerSession`, the counter never reset):
after 60 recipients in a first message, a second message in the same session is refused
its 41st with `452 4.5.3 Too many recipients in this session`. RFC 5321 §4.5.3.1.8: "The
minimum total number of recipients that MUST be buffered is 100 recipients" - for each
message. Test: `A_second_message_in_the_session_takes_its_own_recipients`.

Fixed: one message is limited by `MaxRecipients` (100, then 452 4.5.3) as before.
`MaxRcptPerSession` is checked at MAIL, the way `MaxMessagesPerSession` is: once it is
reached, the next MAIL gets 421 4.7.0 and the session ends, so a message is never cut
short. Its default is now 1000.

### L-2
**Closed** in [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) (`8234c63f`).
**The reply to a connection refused at accept ended in a bare LF**
(`SMTPServer.cs:290` and `:299`, `new StreamWriter(...)` and `WriteLineAsync(message)`):
the platform's line end - CR LF on Windows, LF on Linux. RFC 5321 §2.3.8: lines are
"terminated by the sequence ASCII character "CR" (hex 0D) followed immediately by ASCII
character "LF" (hex 0A)". Test: `The_421_of_a_refused_connection_ends_in_CRLF` - it
passes on Windows and fails on Linux, where the nightly runs it.

Fixed: `WriteReplyAsync` writes CR LF; no other wire writer used the platform's line
end.

### L-3
**Closed** in [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) (`dd8e2314`).
**After a 554 greeting the connection was closed at once** (`SMTPServer.cs:292` and
`:304`): RFC 5321 §3.1: a server that answers a connection with 554 "MUST still wait for
the client to send a QUIT ... before closing the connection and SHOULD respond to any
intervening commands with "503 bad sequence of commands"". Test:
`After_554_the_server_waits_for_QUIT`.

Fixed: the 554 connection is held beside the accept loop: QUIT gets 221, every other
line 503 5.5.1. The hold is bounded - 30 s in all, 10 commands, lines no longer than
`MaxCommandLineLength`, at most `MaxTotalConnections` refusals held at once; beyond that
the server sends the 554 and closes, as before. A 421 refusal still closes at once.

### L-4
**Closed** in [Vanaheimr/Hermod#264](https://github.com/Vanaheimr/Hermod/pull/264) (`c0aa1a1e`).
**After a 421 to AUTH the connection stayed open** (`SMTPSession.cs:282`): the
reply is sent, the session goes on, and answers the next command. RFC 5321 §3.8: 421
means the server is closing the transmission channel - the client stops, the server
holds a connection it said it would close. Test: `After_421_to_AUTH_the_connection_is_closed`.

Fixed: the session ends, as at every other 421.

### L-5
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`BlacklistedIps` and `WhitelistedIps` are compared as text** (`ConnectionTracker.cs:72`, `:79`,
`:148`, `:181`). RFC 5952, Abstract: "all implementations must accept and be able to handle any legitimate RFC
4291 format", and RFC 4291 §2.2 has upper and lower case and leading zeros in it. A blocked client in capitals
is served, without a word in the log. Tests: `A_blocked_address_is_blocked_in_every_form_of_it`,
`An_exempted_address_is_exempted_in_every_form_of_it`, six cases. Guards: the canonical form, and clients that
are in no list.

Fixed: the addresses of both lists are compared as addresses, whatever form they are written in.

### L-6
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`ConnectionTracker` counts by the text of the one address** (`ConnectionTracker.cs:71`, and so for
connections per minute, failed AUTH commands and messages). RFC 4291 §2.5.1: "For all unicast addresses, except
those that start with the binary value 000, Interface IDs are required to be 64 bits long" - a host has 2^64
addresses, and RFC 9099 §2.1.8 speaks of "using a /64 per host". Passwords are guessed without an end, one
address for each few. No RFC asks for limits per client; they are what `RateLimitConfig` promises. Test:
`The_next_address_of_a_slash_64_is_the_same_client`, four cases. Guard:
`The_limits_of_one_client_are_not_those_of_another`.

Fixed: an IPv6 address counts as its /64. A link-local address and one of Teredo share those 64 bits with other
hosts, and count each for itself.

### L-7
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Files are created with the rights the umask leaves** (`MailStorage/FileMailStorage.cs:192`,
`FileMailQueue.cs:723`, `:769`, `FileUserStore.cs:89`), 0644 as a rule: the messages in the store and in the
queue, and the file of the accounts. On Linux and macOS; on Windows the files have the rights of their
directory, and the tests pass. No RFC says who may read the files of a mail server. Tests:
`A_message_in_the_store_is_not_for_everybody_to_read`, `A_message_in_the_queue_is_not_for_everybody_to_read`,
`The_file_of_the_accounts_is_not_for_everybody_to_read`.

Fixed: 0600 for the queue and the accounts, 0640 for the store. Files that exist keep the rights they have.

### L-8
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The cache of policies has no limit, and forgets nothing** (`MtaStsResolver.cs:58`, `:59`), nor does
that of the TLS-RPT records (`Reporting/TlsRptResolver.cs:41`; read, not tested). RFC 8461 §3.2 lets a policy
apply for a year, §3.3 lets it have 64 kilobytes: 1,000 mails to 1,000 names below one domain took 145 MB. No
RFC says how many a sender keeps. Test: `The_policies_of_one_domain_do_not_fill_the_memory`. Guard:
`The_policy_of_a_domain_is_kept_beside_many_others`.

Fixed: 16 million characters of policies, and 2,000 TLS-RPT records; those that end first go.

### L-9
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The reader takes the content of a message/rfc822 part as a new array**
(`EMail/Mime/MimeMessage.cs:716`), at every level: 30 of them round 8 MB took 240 MB. No requirement; the octets
are the same seen from each (RFC 2046 §5.2.1). Test: `A_message_in_a_message_is_not_copied`; the case of two
levels is the guard.

Fixed: the octets of the part are read where they are. One that is encoded, which RFC 2046 §5.2.1 forbids, is
still decoded.

### L-10
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The header is read into objects, whatever the number of its fields**: 700,000 fields of six octets,
4 MB, were 221 MB in memory, and a message of the 25 MB the server takes by default would be more than a
gigabyte. The client needs no account. No RFC has a limit on the number of fields, and none asks for one. Test:
`A_message_of_very_many_header_fields_does_not_take_the_memory_of_the_server`, which takes a refusal for an
answer, too. Guard: `A_message_of_many_header_fields_is_taken`.

Fixed: `SMTPServerConfig.MaxHeaderSize`, a megabyte, before the fields are read: 552 5.3.4.

### L-11
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The buffer of BDAT is set to length 0, and keeps its memory** (`SMTPSession.cs:90`, `:1028`,
`:2839`): 32 MB for a chunk of 20 MB, in each connection, for as long as the client says NOOP. RFC 3030 §2: RSET
"clears all segments sent during that transaction"; of memory it does not speak. Test:
`A_chunk_that_was_given_up_does_not_stay_in_memory`; a chunk that was refused is the guard.

Fixed: the memory is given back with the chunks.

## Outbound security

`SMTPOutboundClient` with `PublicAddressesOnly`, smart host credentials, and DKIM
signing (`OutboundClientTests.Security.cs`, `OutboundClientTests.Dkim.cs`). Covered
without a finding: loopback, private, shared, link-local, benchmarking, "this host",
ULA, IPv6 documentation, and the loopback inside mapped, NAT64 and 6to4 addresses are
not connected to; a smart host on the loopback is; the password goes to a smart host
only over TLS whose certificate is valid for its name - not across a network without
STARTTLS, not to a certificate for another name or one nobody vouches for. RSA and
Ed25519 signatures (RFC 8463), the key of the From: domain, and an 8-bit body verify with
the suite's own verifier. `FileMailQueueTests` open the queue after a crash at each place
it can come; `CertificateChainTests` see the intermediates of a fullchain.pem sent, and a
renewed certificate presented without a restart.

### P-1
**Closed** in [Vanaheimr/Hermod#257](https://github.com/Vanaheimr/Hermod/pull/257) (`106b61b7`).
**The IPv4 documentation ranges counted as public** (`Hermod/IP/PublicAddresses.cs:92`
to `:101`): the list leaves out 192.0.0.0/24 (`octets[2] == 0`), but not 192.0.2.0/24
beside it, nor 198.51.100.0/24 and 203.0.113.0/24 - while 2001:db8::/32, their IPv6
counterpart, is left out. RFC 6890 §2.2.2 lists all three with "Global:
False", and RFC 5737 §3: "Addresses within the TEST-NET-1, TEST-NET-2, and TEST-NET-3
blocks SHOULD NOT appear on the public Internet". With `PublicAddressesOnly`, an MX host
at such an address is connected to - the delivery waits for a timeout and is tried
again, instead of bouncing with 5.4.4 as for every other address that is not public.
Tests: `An_MX_host_without_a_public_address_is_not_connected_to`, three cases.

Fixed: 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 are not public, also mapped into
IPv6 or inside 6to4; such an MX bounces at once with 5.4.4.

The eighth round's key tests (`OutboundClientTests.DkimKeys.cs`) give `DkimSigner` a key of 512 bits and read what `DkimKeyGenerator` and `DkimKeyMaterial` make. Covered without a finding: both make keys of 2048 bits by default, and the generated record names the generated key.

### P-2
**Closed** in [Vanaheimr/Hermod#281](https://github.com/Vanaheimr/Hermod/pull/281)
(`f25adfbf`). **Hermod signed with, and made, RSA keys of fewer than 1024 bits**
(`DNSVerifications/DkimSigner.cs:63` and `:64`, `DNSVerifications/DkimKeyGenerator.cs:35`,
`DNSVerifications/DkimKeyMaterial.cs:51`): `DkimSigner` imports the RSA key it is given
whatever its size, and `DkimKeyGenerator.GenerateKeyPair` and `DkimKeyMaterial.NewRsaPem`
make a key of any size asked for. RFC 8301 §3.2: "Signers MUST use RSA keys of at least
1024 bits for all keys. Signers SHOULD use RSA keys of at least 2048 bits." The mail of a
domain that signs with 512 bits counts as unsigned at every verifier that keeps to RFC
8301, while anyone who factors the key can sign as the domain where one does not (V-14).
Tests: `The_signer_does_not_sign_with_a_key_of_512_bits`,
`The_key_generators_do_not_make_a_key_of_512_bits`;
`The_key_generators_make_keys_of_2048_bits_by_default` is the guard.

Fixed: `DkimKeyMaterial.MinimumRsaKeySize` is 1024: below it the generators throw an
`ArgumentOutOfRangeException`, and `DkimSigner` an `ArgumentException` for the RSA key.

### P-3
**Closed** in [Vanaheimr/Hermod#281](https://github.com/Vanaheimr/Hermod/pull/281)
(`f25adfbf`). **The generated key record was one character-string of 410 characters**
(`DNSVerifications/DkimKeyGenerator.cs:45`): the zone file line is
`selector._domainkey.domain. IN TXT "v=DKIM1; k=rsa; p=..."`, the p= of a 2048-bit key 392
base64 characters. RFC 1035 §3.3: "<character-string> is a single length octet followed by
that number of characters" - 255 at most, so a zone holding the line as it is written
cannot be loaded. RFC 6376 §3.6.2.2: "Strings in a TXT RR MUST be concatenated together
before use with no intervening whitespace" - a long record is written in several strings;
Hermod's own `TXT.PresentationOf` does that. Test:
`The_generated_key_record_is_written_in_strings_of_at_most_255_characters`;
`The_generated_key_record_names_the_generated_key` is the guard.

Fixed: the record is written with `TXT.PresentationOf`, in strings of at most 255 octets.

The thirty-first round's signer tests (`OutboundClientTests.DkimCanonicalization.cs`) send a
message signed by `DkimSigner` both ways it leaves: directly, as text, and relayed from the
queue as its octets - the way the server relays what it received - and verify it with the
suite's own verifier. Covered without a finding: a line of UTF-8 text whose last octet is no
white space of any kind (ü, C3 BC), and spaces and tabs at the end of lines, both ways; a
signer configured with c=relaxed/simple, relaxed/relaxed or simple/simple.

### P-4
**Closed** in [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) (`1105a05e`). **The signer and the ARC sealer took the same octets and characters for white space**
(`DNSVerifications/DkimCanonicalization.cs:149` and `:126`, as in V-29). `DkimSigner.SignOctets`
- the relay's way, for every message it received - reads the message one character per octet:
of à, ą and х the last octet goes, and the body hash is that of another body than every
verifier computes. `SignMessage`, for a message given as text, and `ArcSealer`, take the
NO-BREAK SPACE and the form feed at the end of a line for white space. RFC 6376 §3.4.4, §2.8:
"WSP = SP / HTAB". A mail in French, Polish or Russian relayed through Hermod leaves with a
signature that fails at every verifier that keeps to §3.4.4 - DMARC with it, and the
domain's own p=reject turns against it. Tests:
`A_body_whose_line_ends_in_no_WSP_is_signed_so_that_it_verifies` - à, ą, х relayed; a NO-BREAK
SPACE and a form feed relayed and sent; `A_sealed_body_whose_line_ends_in_no_WSP_validates`;
guards: `A_body_of_UTF_8_text_is_signed_so_that_it_verifies`,
`A_body_with_WSP_at_the_end_of_its_lines_is_signed_so_that_it_verifies`.

Fixed: with V-29 - the signer and the sealer share the canonicalization, which deletes spaces
and tabs, and nothing else.

### P-5
**Closed** in [Vanaheimr/Hermod#346](https://github.com/Vanaheimr/Hermod/pull/346) (`1105a05e`). **A signer configured with c=relaxed hashed the body relaxed**
(`DNSVerifications/DkimSigner.cs:126`, `slash.Length > 1 ? slash[1] : headerCanon`). It writes
`c=relaxed` as configured, and RFC 6376 §3.5 reads that as relaxed/simple: "If only one
algorithm is named, that algorithm is used for the header and "simple" is used for the body".
Over a body that the two canonicalizations make differ - two spaces in a line, one at its end -
the signature fails at every verifier, Hermod's own since V-26 among them. Test:
`A_signer_configured_with_c_relaxed_hashes_the_body_simple`; guard:
`A_signer_configured_with_both_canonicalizations_named_signs_so_that_it_verifies` -
relaxed/simple, relaxed/relaxed, simple/simple.

Fixed: the signer reads its configured c= as every verifier reads the c= it writes
(`DkimCanonicalization.ParseMethods`): "relaxed" is relaxed/simple.

The thirty-third round's signer tests (`OutboundClientTests.DkimHeaders.cs`) send a message
signed by `DkimSigner` through the scripted smart host and read the h= it arrived with, and
verify it with the suite's own verifier. Covered without a finding: the default configuration
signs From, To, Subject, Date and Message-ID; a name listed once more than the message has
instances of it signs their absence, and a Subject added on top breaks the signature (§5.4); two
Comments fields, named twice, are signed from the bottom up, and the two exchanged break it
(§5.4.2); a configured field the message lacks is no obstacle.

### P-6
**Closed** in [Vanaheimr/Hermod#352](https://github.com/Vanaheimr/Hermod/pull/352) (`b0386737`). **The signer signed From only when the configuration named it**
(`DNSVerifications/DkimSigner.cs:132`, `config.SignedHeaders.Split(':')`: the names configured,
of those the message has, and no other). RFC 6376 §5.4: "The From header field MUST be signed
(that is, included in the "h=" tag of the resulting DKIM-Signature header field)"; §6.1.1: "If
the "h=" tag does not include the From header field, the Verifier MUST ignore the
DKIM-Signature header field and return PERMFAIL (From field not signed)". A signer configured
with "to:subject", or with nothing, wrote h=to:subject or an empty h= - a signature no verifier
takes, Hermod's own among them (V-13), and DMARC fails on it. Test:
`A_signer_configured_without_From_signs_From_all_the_same` - to:subject, nothing configured;
guards: `The_default_configuration_signs_From`,
`A_field_named_once_more_than_it_occurs_signs_its_absence`,
`Two_instances_of_a_field_are_signed_from_the_bottom_up`,
`A_configured_field_the_message_lacks_is_no_obstacle`.

Fixed: the signer puts From first in h= when the configuration does not name it; a
configuration that names it keeps its order, and a message without From has its absence signed.

### P-7
**Closed** in [Vanaheimr/Hermod#467](https://github.com/Vanaheimr/Hermod/pull/467) (`f235deeb`). **The signer hashed a body "simple" whose last line is a control character as no
line** (`DNSVerifications/DkimSigner.cs:128`: the body canonicalized by
`DkimCanonicalization.CanonicalizeBody` - see V-43). RFC 6376 §3.4.3, as in V-43. A signer
configured with c=relaxed/simple or c=simple/simple wrote the bh= of
`Report attached.<CRLF><CR><CRLF>` for the body `Report attached.<CRLF><1A><CRLF>`: the
signature fails with the suite's own verifier, as with every other one that reads the body as
it is - and the message fails DMARC on it. Test:
`A_signer_hashing_the_body_simple_keeps_a_last_line_of_a_control_character` - relaxed/simple
with 1A, 1B, 1A and two empty lines, simple/simple with 1A; guard:
`A_signer_signs_a_control_character_at_the_end_so_that_it_verifies` - relaxed/relaxed with a
last line of 1A, relaxed/simple with 1A at the end of a line of other text.

Fixed with V-43: the signer hashes the body as it is.

### P-8
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**`PublicAddresses.IsPublic` knows one documentation prefix of two** (`../IP/PublicAddresses.cs:84`).
RFC 9637 §4, of 3fff::/20: "they MUST NOT be used for actual traffic". Of 2001:2::/48 (benchmarking, RFC 5180)
and 5f00::/16 (the segment identifiers of SRv6, RFC 9602 §6) the registry says that they are not globally
reachable either. No RFC tells a relay which addresses to keep away from: it is what `PublicAddressesOnly`
promises. The relay tries to connect, and the message waits in the queue instead of coming back. Test:
`An_MX_host_without_a_public_address_is_not_connected_to`, three of its cases; the others are the guards.

Fixed: the three prefixes are not public.

### P-9
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**As in [M-14](#m-14), the certificate is not looked at** (`SMTPOutboundClient.cs:999`) - and the
relay signs in to its smart host all the same. RFC 7672 §2.2 does without authentication by DANE there; RFC 4616
§5: PLAIN "should not be used without adequate external data security protection". Test:
`Credentials_go_to_a_smart_host_with_a_valid_certificate_only`; the other three cases are the guards.

Fixed: as [M-14](#m-14), where the relay signs in.

### P-10
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Where a smart host has TLS 1.2 and RSA key transport alone, the relay sends its password**
(`SMTPOutboundClient.cs:1196`); the submission client does not. RFC 9325 §4.1: "Implementations SHOULD NOT
negotiate cipher suites based on RSA key transport, a.k.a. "static RSA"". On Windows; the OpenSSL of Debian, as
.NET uses it, does not offer one, and the test passes there. Test:
`The_password_goes_to_a_smart_host_in_a_session_with_forward_secrecy_only`; its other case is the guard.

Fixed: the relay says that it waits for another one, and signs in nowhere without forward secrecy. The message stays
in the queue.

## MIME and the message format

RFC 2045, 2046, 2047, 2231, 5322 and 2919 as Hermod builds and reads mail:
`MimeMessageBuilder` and the older `TextEMailBuilder`/`HTMLEMailBuilder` (whose
`EMail.ToText()` `MailSender` sends), read back with the suite's own `MessageGrammar`;
`MimeMessage.Parse`, `MailboxAddress`, `MimeDate`, `EncodedWords`, `MimeContentType`,
`TransferEncodings`, `MailReplies` and the older `EMail.Parse` (which
`MdnGeneratingMailStorage` runs on every message it stores) fed what a foreign sender may
legally write, and hostile input with timeouts (`MimeEncodingTests`, `MimeHeaderTests`,
`MimeStructureTests`, `MessageBuilderTests`). Covered without a finding: quoted-printable
lines of at most 76 characters, no white space at a line end, every other octet escaped in
upper case, decoding to the text it encodes; base64 in lines of 76, decoded past line breaks
and stray characters; the encoded words of RFC 2047 §8 (comments, white space between
adjacent words ignored, `_` as a space, B and Q, two charsets in one subject) and the RFC
2231 §5 language suffix; encoded words Hermod writes at most 75 characters, on lines of at
most 76, only phrase-safe characters in a display name, no character split between two
words, reading back as written; RFC 2231 continuations, charset/language and the §4.1 mix, a
non-ASCII file name written as an extended-initial-value; unfolding and the obsolete white
space of A.6.3; the dates of Appendix A and the obsolete dates of §4.3 (two- and three-digit
years, UT/GMT/EST…/PDT, military zones) in `MimeMessage`, the current ones in `EMail`; the
mailboxes and groups of A.1, the empty group of A.5, the source route of A.6.1, a comment
after the angle-addr in RFC 2047 §8; msg-ids with CFWS and a no-fold-literal, In-Reply-To
and References with obsolete phrases, a reply's In-Reply-To and References from a parent
with References, one "Re: "; boundaries Hermod writes of the RFC 2046 grammar, absent from
the parts, no prefix of each other, parts split where written, `message/rfc822` in
7bit/8bit, non-ASCII text as quoted-printable UTF-8; the RFC 2046 §5.1.1 example (implicit
typing, preamble, epilogue, the CRLF before a delimiter), transport padding in
`MimeMessage`, the text/plain us-ascii default, `multipart/digest` parts as messages; Date
and From once and every singular field at most once, `MIME-Version: 1.0`, header fields of
printable ASCII in CRLF lines folded to 78, a date-time with the right weekday and zone,
msg-ids of the grammar, a built message reading back as built, header values with a line
break refused; and in time: a 4 MB encoded word, 400 000 unfinished ones, 200 000 parameter
sections, a Content-Type comment a million deep, multiparts and `message/rfc822` 5000 deep,
100 000 parts, a missing close delimiter.

### E-1
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`f627d5a3`).
**A comment after the address named the mailbox**
(`EMail/Mime/MailboxAddress.cs:107` and `:113`, used by
`DNSVerifications/DkimSigning.cs:58`): `Parse` takes the address from the *last* `<` outside
quotes - `var lt = LastTopLevel(Mailbox, '<')` - which does not skip comments, and keeps
whatever is between `<` and `>`: `Mailbox[(lt + 1)..gt]`, no comment removed; a bare
addr-spec keeps its obsolete white space too. RFC 5322 §3.4: `angle-addr = [CFWS] "<"
addr-spec ">" [CFWS]` - a comment after the address is CFWS, not a mailbox; Appendix A.5 and
A.6.3 read `<pete(his account)@silly.test(his host)>` as pete@silly.test and
`<jdoe@machine(comment).  example>` as jdoe@machine.example; §4: obsolete forms "MUST be
accepted and parsed by a conformant receiver". So `From: mallory@evil.example
(<ceo@company.example>)` - whose author is mallory@evil.example for every RFC 5322 reader
and for Hermod's own DMARC check (`MailAddressParser`) - is ceo@company.example in
`MimeMessage.From`, `EMail.From` and `DkimSigning.FromDomain`. An application shows and
answers a sender the DMARC check never saw, and the outbound relay signs with the DKIM key
of company.example, a domain the From does not name: on a relay with keys for several
domains, anyone who may submit gets a valid signature of another domain over a text of his
own. `Alice <alice@example.org> (sent via <mallory@evil.example>)` goes to mallory, display
name "Alice <alice@example.org>". Tests: `Comments_are_no_part_of_the_address` (six cases:
A.5 twice, A.6.1, A.6.3, two comments after the address),
`The_DKIM_signing_domain_is_the_From_domain_RFC_5322_reads`.

Fixed: the `<` and `>` of the angle-addr are looked for outside quotes and comments, and
the addr-spec is read by the new `MailAddressParser.NormalizeAddrSpec`: comments and the
white space around words, dots and `@` go. `mallory@evil.example
(<ceo@company.example>)` is mallory@evil.example in `MimeMessage`, `EMail`, the read
receipt and `DkimSigning`, as for the DMARC check. In the old form `addr (Name)` a
comment that holds an `@` names nobody.

### E-2
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`3cdea7d4`).
**A date with nested comments took quadratic time**
(`EMail/Mime/MimeDate.cs:76`): `while (Comment.IsMatch(text)) text = Comment.Replace(text, "
");` with `Comment` = `\([^()]*\)` removes one level per pass and copies the whole value
each time - a comment n deep costs n passes over 2n characters. RFC 5322 §3.2.2: `comment =
"(" *([FWS] ccontent) [FWS] ")"`, `ccontent = ctext / quoted-pair / comment` - nesting is
legal at any depth. A 16 KB Date takes 3.3 s in `MimeMessage.Parse`, 1 MB takes hours; the
sender writes the Date, and every application reading mail with `MimeMessage.Parse` hangs on
it (the server itself does not call it). Test:
`A_date_with_deeply_nested_comments_is_parsed_in_time` (no result after 2 s).

Fixed: one pass turns every comment, however deep, into a space; a Date with a comment
10 000 deep is read at once.

### E-3
**Closed** in [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) (`c2c3d7b3`).
**Header lines of more than 998 characters** (`EMail/Mime/MimeEncoding.cs:218`,
`:253` and `:332`): `Fold` breaks only between the pieces it is given - for ASCII
`Text.Split(' ')` - so a piece longer than a line stays one line; `Parameter` writes a
non-ASCII value as one `name*=utf-8''…` without RFC 2231 continuations. RFC 5322 §2.1.1:
"Each line of characters MUST be no more than 998 characters". A subject holding a URL of
1200 characters is a line of 1221 (`MimeMessageBuilder` and `TextEMailBuilder`); an
`Autocrypt` header - which the builder names as what `Headers` is for - with 3000 characters
of key data a line of 3009; an attachment named in 120 Chinese characters a `filename*=`
line of 1102. Relays cut, wrap or refuse such lines; a cut breaks the DKIM signature.
Encoded words and RFC 2231 §3 continuations exist for this. Tests:
`No_line_is_longer_than_998_characters`, four cases.

Fixed: a piece too long for a line is broken where the field's grammar allows: free text
and a display name as encoded words, a parameter in RFC 2231 continuations, a long ASCII
word in a further header of `MimeMessageBuilder` folded inside; `Fold` refuses what has
no place to fold, such as a message id that long.

### E-4
**Closed** in [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) (`789aab82`).
**The older builders' boundary held `<`**
(`EMail/Helpers/MailContentType.cs:235`): `MIMEBoundary = "-8<--" + ContentType… + "--8<--"
+ … + "--8<-"`. RFC 2046 §5.1.1: `boundary := 0*69<bchars> bcharsnospace`, `bcharsnospace :=
DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," / "-" / "." / "/" / ":" / "=" / "?"` - "a
set of characters known to be very robust through mail gateways"; `<` is not among them.
Every multipart `TextEMailBuilder`/`HTMLEMailBuilder` write (text with HTML, attachments,
PGP/MIME) carries one; a reader holding to the grammar finds no parts. Test:
`The_older_builders_boundary_follows_the_grammar`.

Fixed: the older builders take the MIME writer's boundary, `=_` and 32 hex digits.

### E-5
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`d51d3a28`).
**`EMail.Parse` threw on transport padding and on a multipart without delimiters**
(`EMail/Helpers/EMailBodypart.cs:183` and `:195`): a delimiter is `line == "--"
+ boundary`, exactly, so one with spaces or a tab after it is none; with none found,
`this.MailBody = listOfList[0]` indexes an empty list - `ArgumentOutOfRangeException`. RFC
2046 §5.1.1: `transport-padding := *LWSP-char ; Composers MUST NOT generate non-zero length
transport padding, but receivers MUST be able to handle padding added by message
transports`; "If a boundary delimiter line appears to end with white space, the white space
must be presumed to have been added by a gateway, and must be deleted". A padded message, or
any multipart without delimiter lines, makes `EMail.Parse` throw -
`MdnGeneratingMailStorage` catches it and sends no read receipt; an application gets the
exception. Tests: `Delimiter_lines_with_transport_padding_are_read_by_EMail`,
`A_multipart_without_delimiters_is_read_by_EMail`.

Fixed: spaces and tabs at the end of a line are ignored when it is compared with the
delimiters, and a multipart without a delimiter line keeps its body and has no parts.

### E-6
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`3cdea7d4`).
**White space or a comment inside the time made it 00:00:00**
(`EMail/Mime/MimeDate.cs:79` and `:93`): the value is split into tokens at white space and
the time must be one token matching `^(\d{1,2}):(\d{2})(?::(\d{2}))?$`; `09 : 55 : 06` is
five tokens, none a time, and the date comes back without its time - silently wrong. RFC
5322 §4.3: `obs-hour = [CFWS] 2DIGIT [CFWS]`, `obs-minute`, `obs-second` alike; A.6.3 `Date
: Fri, 21 Nov 1997 09(comment):   55  :  06 -0600`; §4: "MUST be accepted and parsed by a
conformant receiver". Tests: `White_space_and_comments_inside_the_time_are_parsed`, two
cases.

Fixed: the white space around the colons of the time is removed after the comments, so
`09(comment):   55  :  06` is 09:55:06.

### E-7
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`da5e79b2`).
**`EMail.Parse` did not read obsolete zones or comments in the time**
(`EMail/EMail.cs:161`, `ParseDate`): only a trailing comment is removed, the rest goes to
`DateTimeOffset.TryParseExact`/`TryParse`, which know neither "EST" nor "UT" nor CFWS in the
time; Date is then `default` - 0001-01-01. RFC 5322 §4.3: `obs-zone = "UT" / "GMT" / "EST" /
"EDT" / "CST" / "CDT" / "MST" / "MDT" / "PST" / "PDT" / …`; `obs-hour = [CFWS] 2DIGIT
[CFWS]`; §4: "MUST be accepted and parsed". `MimeMessage` reads the zones, `EMail` does not.
Tests: `An_obsolete_date_is_parsed_by_EMail`, four cases.

Fixed: `EMail.ParseDate` asks `MimeDate` first, and the .NET parsers only for what it
does not read.

### E-8
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`b879bcb0`).
**An obsolete msg-id was kept as raw text** (`EMail/Mime/MimeMessage.cs:272` and
`:371`): `MessageIdPattern = <([^<>\s]+)>` allows no white space or comment inside the
brackets; without a match `MessageId` is the whole header value, brackets and blanks
included - which a reply cannot name (`MimeMessageBuilder` refuses it). RFC 5322 §4.5.4:
`obs-id-left = local-part`, `obs-id-right = domain`; A.6.3 `Message-ID  : <1234   @
local(blah)  .machine .example>` is 1234@local.machine.example; §4: "MUST be accepted and
parsed". Test: `An_obsolete_message_id_is_read`.

Fixed: msg-ids are read in one walk over the value that skips quoted phrases and
comments, and what is between `<` and `>` goes through `NormalizeAddrSpec`.

### E-9
**Closed** in [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) (`54257198`).
**A reply to a parent without References forgot its In-Reply-To**
(`EMail/Mime/MailReplies.cs:123`): `var thread =
Original.References.Concat(Original.MessageId…)` - the parent's In-Reply-To is never looked
at. RFC 5322 §3.6.4: a reply "SHOULD have "In-Reply-To:" and "References:" fields as
appropriate", constructed so that "If the parent message does not contain a "References:"
field but does have an "In-Reply-To:" field containing a single message identifier, then the
"References:" field will contain the contents of the parent's "In-Reply-To:" field followed
by the contents of the parent's "Message-ID:" field". Replies to mail from programs that
write only In-Reply-To lose the thread's first message. Test:
`A_reply_to_a_parent_without_References_takes_its_In_Reply_To`.

Fixed: a parent without References but with one id in In-Reply-To gives that id followed
by its Message-ID.

### E-10
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`a2815740`).
**A part with an unknown Content-Transfer-Encoding was shown as text**
(`EMail/Mime/TransferEncodings.cs:48`, `EMail/Mime/MimeMessage.cs:685`): an encoding other
than base64/quoted-printable is taken as the octets themselves (`_ => Body.ToArray()`), and
the part stays `text/plain` - `TextBody`, not an attachment. RFC 2045 §6.4: "Any entity with
an unrecognized Content-Transfer-Encoding must be treated as if it has a Content-Type of
"application/octet-stream", regardless of what the Content-Type header field actually says".
Test: `A_part_with_an_unknown_transfer_encoding_is_no_text`.

Fixed: such a part is application/octet-stream, its parameters kept - an attachment.

### E-11
**Closed** in [Vanaheimr/Hermod#269](https://github.com/Vanaheimr/Hermod/pull/269) (`c9d139bb`).
**Quoted-printable decoding kept trailing white space**
(`EMail/Mime/TransferEncodings.cs:115`): every octet but "=" is copied. RFC 2045 §6.7 rule
3: "when decoding a Quoted-Printable body, any trailing white space on a line must be
deleted, as it will necessarily have been added by intermediate transport agents". Test:
`Trailing_white_space_is_deleted_when_decoding`.

Fixed: spaces and tabs before a line end or the end of the body are deleted; `=20`,
`=09` and the white space before a soft line break stay.

### E-12
**Closed** in [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) (`e0181d57`).
**`MimeMessageBuilder` wrote a singular field twice**
(`EMail/Mime/MimeMessageBuilder.cs:163` to `:165`): the further `Headers` are checked only
for a valid name (`IsFieldName`) and written after the builder's own, so
`Headers.Add(("From", …))` gives two From fields - though the builder's remarks say refusing
line breaks is to stop "a second From:, a Bcc:" being smuggled in. RFC 5322 §3.6: orig-date
and from have a maximum of 1, as have sender, reply-to, to, cc, bcc, message-id,
in-reply-to, references, subject. Readers pick different ones (Hermod's `MimeMessage` the
first). Tests: `A_singular_field_among_the_further_headers_is_not_written_twice`, five
cases.

Fixed: a further header named like a field of maximum one is refused with an
`ArgumentException`; each of them is written from its own property only.

### E-13
**Closed** in [Vanaheimr/Hermod#270](https://github.com/Vanaheimr/Hermod/pull/270) (`a16dfd1a`).
**The older builders wrote the List-ID description raw** (`EMail/Builder.cs:448`,
`EMail/Helpers/ListId.cs:65`): `SetEMailHeader("List-ID", ListId.Value.ToString())`, `Value`
= `$"{Name} <{Identification}>"` with the decoded name - `List-ID: Grüße, Freunde
<friends.list.example.org>`: 8-bit in a 7bit message, a comma in what must be a phrase. RFC
2919 §3: "The list header fields are subject to the encoding and character restrictions for
mail headers", `list-id-header = "List-ID:" [phrase] "<" list-id ">" CRLF`; RFC 5322 §2.2:
field bodies of printable US-ASCII. Test:
`A_list_description_is_written_as_a_phrase_of_ASCII`.

Fixed: the description is written as a phrase (`MimeEncoding.Phrase`): atoms, a quoted
string or encoded words.

### E-14
**Closed** in [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) (`76eb49e8`).
**`EMail.Parse` read the media type and the name `boundary` with case**
(`EMail/Helpers/MailContentType.cs:148`, `EMail/Helpers/EMailBodypart.cs:172`, `:66` and
`:72`): the media type is mapped to `MailContentTypes` with a case-sensitive
`Enum.TryParse`, so `Multipart/Mixed`, `MULTIPART/SIGNED` or `Multipart/Report` is
`unknown` and has no boundary; and the body is split only when the Content-Type text
`Contains("boundary=")`, with that case, so `Boundary=xyz` is read as the boundary and then
not used. RFC 2045 §5.1: "The type, subtype, and parameter names are not case sensitive."
The parts of such a multipart are lost: the whole body is one text. A `Multipart/Signed`
whose signature is valid is `IsPgpSigned` false, and `VerifyPgpSignature` says
`NoSignature`; a `Multipart/Encrypted` is `IsPgpEncrypted` false, and `DecryptPgp` throws
"This e-mail is not an OpenPGP/MIME encrypted message!" (`EMail.cs:512`). `MimeMessage`
reads all of these. Tests: `The_media_type_and_parameter_names_are_read_without_case_by_EMail`
(five spellings), `A_signed_message_verifies_whatever_the_case_of_its_type` and
`An_encrypted_message_decrypts_whatever_the_case_of_its_type` (two each).

Fixed: `MailContentType.TryParse` reads the value with `MimeContentType.Parse`, the parser
of the MIME reader, and maps the lower-cased type to `MailContentTypes`; the boundary is
read whatever the case of its name.

### E-15
**Closed** in [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) (`76eb49e8`).
**`EMail.Parse` took white space around `=` and comments in the Content-Type
for part of the names and values** (`EMail/Helpers/MailContentType.cs:129` and `:174`): the
value is split at every `;` and each piece trimmed; the type is the first piece as it
stands, a parameter is found with `StartsWith("boundary=")`. So `boundary = xyz` is no
boundary, `boundary=xyz (a comment)` the boundary `xyz (a comment)`, and `multipart/mixed (a
comment)` an unknown type. RFC 2045 §1: the MIME header fields "are subject to the general
syntactic rules for header fields specified in RFC 822" - white space between the tokens of
a structured field - and "can include RFC 822 comments, which have no semantic content and
should be ignored during MIME processing". `MimeMessage` reads them. Test:
`White_space_and_comments_in_the_Content_Type_are_read_by_EMail` (three cases).

Fixed: the same parser drops comments and the white space between tokens, unquotes values
and joins RFC 2231 sections.

### E-16
**Closed** in [Vanaheimr/Hermod#276](https://github.com/Vanaheimr/Hermod/pull/276) (`76eb49e8`).
**`EMail.Parse` took a body for a multipart when its Content-Type held the text
`boundary=`** (`EMail/Helpers/EMailBodypart.cs:172`): whether a body is split into parts is
decided by `ContentType.Text.Contains("boundary=")`, not by the type. A multipart of a
subtype `MailContentTypes` does not list - multipart/related, multipart/digest - is
`unknown`, its boundary is not read, and it has no parts; RFC 2046 §5.1.7: "MIME
implementations must in general treat unrecognized subtypes of "multipart" as being
equivalent to "multipart/mixed"". A text/plain with a parameter `x-boundary=xyz` is split
at the delimiter `"--" + null`, a line `--`: the text after it is gone. RFC 2045 §5.1:
"Parameters are modifiers of the media subtype"; RFC 2046 §5.1.1 defines `boundary` for
multipart. Tests: `An_unrecognised_multipart_subtype_is_read_as_mixed_by_EMail`,
`A_text_with_a_parameter_ending_in_boundary_is_not_split_by_EMail`.

Fixed: the new `MailContentType.IsMultipart` is true for every multipart subtype, also one
the enum does not list; `EMailBodypart` splits a body when it is a multipart with a
boundary, and the boundary is read for multiparts only.

### E-17
**Closed** in [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) (`3d2d3e03`). **A Content-ID with a comment was not read as a msg-id**
(`EMail/Mime/MimeMessage.cs:176`: the field body trimmed of white space and of `<` and `>`
at its ends, nothing else; `:786`: `FindByContentId` compares with that; `:692`, `:693`: the
root of a multipart/related is the part whose Content-ID is start= so read). RFC 2045 §7:
`id := "Content-ID" ":" msg-id`; RFC 5322 §3.6.4: `msg-id = [CFWS] "<" id-left "@" id-right
">" [CFWS]` - a comment before or after the brackets is no part of the id, as the reader
already knows for Message-ID, In-Reply-To and References (`:792` and on). `Content-ID:
<logo@example.org> (the logo)` is read as "logo@example.org> (the logo)": the cid: URL the
HTML names the image by finds no part (RFC 2392 §2), and the root start= names is not
found - the HTML of the message is lost when the root is not the first part. Tests:
`A_Content_ID_with_a_comment_names_its_part` - a comment after it, before it;
`The_root_start_names_is_found_by_a_Content_ID_with_a_comment`; guard:
`A_Content_ID_of_the_usual_kind_names_its_part`.

Fixed: a Content-ID is read as the msg-id it is, as Message-ID is - the comments around it
no part of it - and so is start=; `FindByContentId` takes a Content-ID either way. One that
is no msg-id is read as before.

### E-18
**Closed** in [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) (`3d2d3e03`). **A part of a disposition type the reader does not know was lost**
(`EMail/Mime/MimeContentType.cs:505`: `IsAttachment` is "attachment" and nothing else;
`EMail/Mime/MimeMessage.cs:146` to `:148`: a text is an attachment only with a file name).
RFC 2183 §2.8: "Unrecognized disposition types should be treated as `attachment'". A
text/plain marked `Content-Disposition: x-archive` beside the body is neither the body -
the first text is - nor an attachment: the reader lists it nowhere. Test:
`A_part_of_an_unknown_disposition_type_is_an_attachment`; guard:
`A_text_marked_attachment_is_an_attachment`.

Fixed: `MimeContentDisposition.IsAttachment` is every disposition but inline, and the new
`IsInline` is inline: a part of a type the reader does not know is an attachment.

### E-19
**Closed** in [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) (`3d2d3e03`). **A text marked inline with a file name was taken for an attachment**
(`EMail/Mime/MimeMessage.cs:146` to `:148`: a text/plain or text/html with a file name is an
attachment, whatever its Content-Disposition says; `:721`: an attachment is no body). RFC
2183 §2.1: "A bodypart should be marked `inline' if it is intended to be displayed
automatically upon display of the message", and §2.3: the filename parameter is one of
either disposition. A message whose one text is `Content-Disposition: inline;
filename="notes.txt"` has no body, and its text is listed as an attachment. The file name
decides where the sender said nothing; where the sender said inline, inline decides. Test:
`A_text_marked_inline_with_a_file_name_is_the_body`; guards:
`Inline_is_shown_and_attachment_is_not` - inline, attachment with a file name.

Fixed: a text marked inline is not an attachment, a file name or not - the body, where it is
the first; a second such text of a multipart/mixed, not the body, is listed beside it as
before.

### E-20
**Closed** in [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) (`3d2d3e03`). **A Content-ID was written whether it was a msg-id or not**
(`EMail/Mime/MimeEntity.cs:222`: the Content-ID given, trimmed of `<`, `>` and spaces,
refused only for a line break or a NUL; `:236`: written in angle brackets; `:92`: the header
line written as US-ASCII, a character outside it a "?"). RFC 2045 §7: `id := "Content-ID"
":" msg-id`; RFC 5322 §3.6.4: `msg-id = "<" id-left "@" id-right ">"`, `id-left =
dot-atom-text`, printable US-ASCII. `ContentId: "logo"` is written `Content-ID: <logo>`,
`"my logo@example.org"` with its space; `"bild-ä@example.org"` is written
`<bild-?@example.org>` - another id than the one the HTML refers to by `cid:`, so the
picture is not shown. Tests: `A_Content_ID_that_is_no_msg_id_is_not_written` - no @, a
space, a non-ASCII character; either refused or written as the msg-id it is; guard:
`A_Content_ID_that_is_a_msg_id_is_written`.

Fixed: a Content-ID that is no msg-id - id-left "@" id-right, printable US-ASCII, no white
space - is refused with an ArgumentException, as a line break in it was.

### E-21
**Closed** in [Vanaheimr/Hermod#317](https://github.com/Vanaheimr/Hermod/pull/317) (`3d2d3e03`). **A multipart/related was written without its type parameter**
(`EMail/Mime/MimeEntity.cs:296` to `:300`: the parameters the caller gave, and the
boundary). RFC 2387 §3.1: "The type parameter must be specified and its value is the MIME
media type of the "root" body part", and §3.2: without start, the root is the first part.
`new MimeMultipart("related", [ html, image ])` is written `Content-Type:
multipart/related; boundary=...`; the writer knows the root and its type. Test:
`A_multipart_related_has_the_type_of_its_root`; guard:
`A_multipart_related_keeps_the_type_it_is_given`.

Fixed: a multipart/related given no type has the media type of its root - the part start
names, the first without; a type given is kept.

### E-22
**Closed** in [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) (`5395acc9`). **The subject of a reply to a list's post had two "Re: "**
(`EMail/Mime/MailReplies.cs:71`: the prefixes taken away are those at the beginning of the
subject; `:92`, `:98`: "Re: " before what is left). RFC 5322 §3.6.5: the subject of a reply
"MAY start with the string "Re: " [...] followed by the contents of the "Subject:" field
body of the original message. If this is done, only one instance of the literal string
"Re: " ought to be used since use of other strings or more than one instance can lead to
undesirable consequences." A list puts its tag before the subject - "[dev] Re: Hello" -
and the reply is "Re: [dev] Re: Hello"; the reply to that is the same, with two "Re: " in
it still. Tests: `The_subject_of_a_reply_has_one_Re` - "[dev] Re: Hello", "Re: [dev] Re:
Hello"; guards: `The_subject_of_a_reply_is_Re_and_the_original` - "[dev] Hello", "Re: Re:
Hello".

Fixed: the prefixes are taken away where a list's tag stands among them too, and the tag is
kept, once, before the subject: the reply to "[dev] Re: Hello" is "Re: [dev] Hello", and
the reply to that the same. Brackets that are no list's tag - "[PATCH 1/3]" - stay.

### E-23
**Closed** in [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) (`5395acc9`). **White space inside the angle brackets of List-Post lost the list**
(`EMail/Mime/MailReplies.cs:74`: `<mailto:` without white space, the address up to `>` or
`?`; `:161`: an address with a space in it is none). RFC 2369 §2: "The contents of the list
header fields mostly consist of angle-bracket ('<', '>') enclosed URLs, with internal
whitespace being ignored. MTAs MUST NOT insert whitespace within the brackets, but client
applications should treat any whitespace, that might be inserted by poorly behaved MTAs,
as characters to ignore." `List-Post: <mailto:list@` folded before `example.org>`, or `<
mailto:list@example.org >`, names no list: the reply to the list goes to the sender.
Tests: `White_space_inside_the_angle_brackets_of_List_Post_is_ignored` - folded inside the
URL, around it; guard: `List_Post_names_the_list_its_mailto_URL_names`.

Fixed: white space inside the angle brackets is taken away before the URL is read, so a
folded List-Post names its list.

### E-24
**Closed** in [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) (`5395acc9`). **List-Post was read for the first mailto anywhere in it**
(`EMail/Mime/MailReplies.cs:74`, `:159`: the first `<mailto:` in the field, in a comment
or after what is to be ignored). RFC 2369 §2: "client applications MUST follow the
following guidelines for handling the contents of the header fields": a field that,
"following any leading whitespace, including comments", begins with no `<` SHOULD be
ignored; "Any characters following an angle bracket enclosed URL SHOULD be ignored, unless
a comma is the first non-whitespace/comment character after the closing angle bracket";
and "If a sub-item (comma-separated item) within the field is not an angle-bracket
enclosed URL, the remainder of the field [...] SHOULD be ignored." `(not
<mailto:wrong@example.org>) <mailto:list@example.org>` posted to wrong@example.org;
`<https://example.org/post> (moderated) <mailto:other@example.org>` and
`<https://example.org/post>, by mail: <mailto:other@example.org>` to other@example.org,
which the field does not name. Tests: `List_Post_is_read_as_RFC_2369_says` - those three;
guards: `List_Post_names_the_list_its_mailto_URL_names` - a mailto URL, one after another
and a comma, a comment after it, NO.

Fixed: List-Post is read as RFC 2369 §2 has it - leading comments skipped, nested ones
too; a field beginning with anything else but `<` names no list; after a URL, only a comma
leads to the next - and the first mailto URL among them names the list, through
`MailtoUri`.

### E-25
**Closed** in [Vanaheimr/Hermod#318](https://github.com/Vanaheimr/Hermod/pull/318) (`5395acc9`). **The older builder wrote List-Post's mailto URL with the address as it is**
(`EMail/Builder.cs:458`: `<mailto:` + the address + `>`). RFC 2369 §2: the list header
fields hold URLs; RFC 6068 §2: "A number of characters that can appear in <addr-spec> MUST
be percent-encoded: these are the characters that cannot appear in a URI according to
[STD66] as well as "%" (because it is used for percent-encoding) and all the characters in
gen-delims except "@" and ":" (i.e., "/", "?", "#", "[", and "]")." The list
`dev?announce@lists.example.org` is written `<mailto:dev?announce@lists.example.org>` - a
URL whose address is "dev", the rest a header field; `list#1@` begins a fragment, `list%1@`
a percent-encoding that is none, and `dev/announce@` a path. Hermod has `MailtoUri.Of` for
this since #316. Tests: `List_Post_names_the_lists_address` - a slash, a question mark, a
number sign, a percent sign; guard: `List_Post_of_an_address_of_the_usual_kind`.

Fixed: the older builder writes `MailtoUri.Of` the address - "/", "?", "#" and "%"
percent-encoded - so the URL names the list's address.

### E-26
**Closed** in [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) (`c97be4d5`). **A text of a subtype the reader does not know was an attachment**
(`EMail/Mime/MimeMessage.cs:157`: text/plain and text/html are the texts to show; `:164`,
`:165`: every other type is an attachment; `:738`, `:741`: only text/plain and text/html are
the body). RFC 2046 §4.1.4: "Unrecognized subtypes of "text" should be treated as subtype
"plain" as long as the MIME implementation knows how to handle the charset." A mail that is
text/markdown, or text/x-log, in UTF-8 or US-ASCII has no body: its text is listed as an
attachment, the only one; the first part of a multipart/mixed alike. Tests:
`A_text_of_an_unknown_subtype_is_text` - text/markdown and text/x-log the message,
text/markdown the first part of a multipart/mixed; guard:
`A_text_marked_attachment_is_listed_whatever_its_subtype` - a text/calendar marked
attachment, with a file name.

Fixed: a text of another subtype, in a charset the reader knows, not marked attachment nor
given a file name but inline, is the body where there is no text/plain; beside one it stays
an attachment - the text/calendar of an invitation. In a charset the reader does not know it
is an attachment, as §4.1.4 says.

### E-27
**Closed** in [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) (`c97be4d5`). **A message part of a subtype the reader does not know was lost**
(`EMail/Mime/MimeMessage.cs:161`: every message/* but rfc822 and global is no attachment -
"the report parts of a bounce or a read receipt" - and no text either). RFC 2046 §5.2.4:
"MIME implementations must in general treat unrecognized subtypes of "message" as being
equivalent to "application/octet-stream"" - which the reader lists as an attachment. A message/http, a
message/sipfrag (RFC 3420), a message/x-example in a multipart/mixed is neither the text nor
an attachment: the reader shows no trace of it. Tests:
`A_message_part_of_an_unknown_subtype_is_an_attachment` - those three; guards:
`A_forwarded_message_is_an_attachment`, `The_report_parts_of_a_bounce_are_no_attachments` -
message/delivery-status and text/rfc822-headers of a multipart/report.

Fixed: the parts of a report are named - delivery-status, disposition-notification and
their global forms, feedback-report, tracking-status, global-headers, text/rfc822-headers -
and a message of any other subtype is an attachment.

### E-28
**Closed** in [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) (`c97be4d5`). **An attached message with UTF-8 in its header was written message/rfc822**
(`EMail/Mime/MimeEntity.cs:468`, `:486`: `MimeAttachedMessage` is message/rfc822 whatever
it carries). RFC 6532 §3.7: a message is a "message/global message" if "it contains 8-bit
UTF-8 header values", and message/global is the media type for one - "otherwise identical
to that of a message/rfc822 part"; RFC 2046 §5.2.1: message/rfc822 "indicates that the body
contains an encapsulated message, with the syntax of an RFC 822 message", whose header is
US-ASCII (RFC 5322 §2.2). A forwarded message with "Grüße" in its subject, or "Jürgen Müller"
or `jürgen@bücher.example` in From, is attached as message/rfc822: a reader that is no
SMTPUTF8 reader is promised a header it can read. Tests:
`An_attached_message_with_UTF_8_in_its_header_is_message_global` - the subject, the name of
From, its address; guards: `An_attached_message_with_an_ASCII_header_is_message_rfc822` - a
UTF-8 body; `A_message_global_part_is_read_as_its_message`.

Fixed: an attached message with 8-bit in a header of its own or of one of its parts is
message/global.

### E-29
**Closed** in [Vanaheimr/Hermod#326](https://github.com/Vanaheimr/Hermod/pull/326) (`c97be4d5`). **An attached message with a line over 998 octets or a NUL was written 7bit or 8bit**
(`EMail/Mime/MimeEntity.cs:473` to `:487`: 7bit when no octet is above 127 and none is NUL,
8bit otherwise - the lengths of the lines never looked at). RFC 2045 §2.7 and §2.8: 7bit and
8bit data are "relatively short lines with 998 octets or less between CRLF line separation
sequences", and "no NULs are allowed"; §2.9: binary data is data "where any sequence of
octets whatsoever is allowed"; §6.2: "7bit", "8bit", and "binary" "all mean that the
identity (i.e. NO) encoding transformation has been performed. As such, they serve simply
as indicators of the domain of the body data" - and RFC 2046 §5.2.1: "No encoding other
than "7bit", "8bit", or "binary" is permitted for the body of a "message/rfc822" entity". A message with a line of 1000 US-ASCII octets is written 7bit;
one of 1000 octets with "Grüße" in it 8bit, and one with a NUL 8bit too: what is no 7bit and
no 8bit data is said to be, and a relay that keeps to the 1000 octets of a line (RFC 5321
§4.5.3.1.6) breaks it. Tests: `An_attached_message_that_is_no_7bit_and_no_8bit_data_is_binary`
- a line of 1000 US-ASCII octets, of 1000 octets 8-bit, a NUL; guard:
`An_attached_message_of_short_US_ASCII_lines_is_7bit` - a line of 998.

Fixed: the lines are measured, after their line ends are made CRLF; a line over 998 octets
or a NUL is binary. The message is still attached octet for octet - a mail that carries a
binary one is binary, and needs BDAT with BODY=BINARYMIME (RFC 3030) to be sent.

### E-30
**Closed** in [Vanaheimr/Hermod#377](https://github.com/Vanaheimr/Hermod/pull/377) (`5cd27ce2`). **`MimeMessageBuilder.Recipients` named one of two recipients whose local-parts
differed in case alone** (`EMail/Mime/MimeMessageBuilder.cs:107` to `:111`: the addresses of To,
Cc and Bcc made distinct in lower case). The property is "the RCPT TO of its envelope"; RFC 5321
§2.4: "The local-part of a mailbox MUST BE treated as case sensitive ... for some hosts, the
user "smith" is different from the user "Smith"" - as C-27, in the builder. An application that
takes the RCPT TO from it sends to `Smith@example.org` and not to `smith@example.org`. Test:
`The_recipients_of_the_envelope_keep_local_parts_that_differ_in_case_alone`; guard:
`A_recipient_whose_domain_differs_in_case_alone_is_one_recipient_of_the_envelope`.

Fixed: as C-27, by `Idna.MailboxKey` - and a domain in U-labels and the same in A-labels,
which the builder had made two recipients, is one.

### E-31
**Closed** in [Vanaheimr/Hermod#392](https://github.com/Vanaheimr/Hermod/pull/392) (`0c48eeaf`). **An address whose quoted local-part holds a "<" or a ">" was not read**
(`MailAddressParser.cs:71`, `:74`: the last "<" of a mailbox begins its angle-addr and the first
">" after it ends it, inside a quoted-string or not). RFC 5322 §3.4.1: `local-part = dot-atom /
quoted-string / obs-local-part`; §3.2.4: `qtext = %d33 / %d35-91 / %d93-126 / obs-qtext` - "<"
(60) and ">" (62) are qtext, as the other specials of §3.2.3 are; §4.4: `obs-local-part = word
*("." word)`, a word an atom or a quoted-string, and §4: obsolete forms "MUST be accepted and
parsed by a conformant receiver". `"a<b"@victim.example` was no address at all, nor was
`Name <"a>b"@victim.example>`, `a."b<c".d@victim.example` or the same in a group; of
`"a<b"@victim.example, me@evil.example` the second alone was read. The parser is what the
server reads From: with (`EMailMessage.cs:116`) and counts its authors with
(`SMTPSession.cs:2040`) - see V-41. Test: `An_angle_bracket_in_a_quoted_local_part_is_text` -
the six; guard: `Specials_in_a_quoted_string_are_text` - ">", ",", "(", ":" and "@" in a quoted
local-part, "<", ">" and "," in a quoted display-name, an escaped quote before a "<".

Fixed: the angle-addr of a mailbox is the one whose "<" and ">" lie outside the quoted-strings
of the display-name and the local-part, and outside a domain-literal.

### E-32
**Closed** in [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) (`bbb000ca`). **A field `EMail.Parse` read folded onto short lines was written back by `ToText` as
one line** (`EMail/EMail.cs:238`, `Unfold`: each field kept unfolded, its CRLFs removed - as
RFC 5322 §2.2.3 has it for reading; `:721` to `:725`, `ToText`: `kvp.Key + ": " + kvp.Value`, a
field on one line, folded nowhere). RFC 5322 §2.1.1: "Each line of characters MUST be no more
than 998 characters, and SHOULD be no more than 78 characters, excluding the CRLF"; RFC 5321
§4.5.3.1.6: "The maximum total length of a text line including the <CRLF> is 1000 octets
(not counting the leading dot duplicated for transparency)". A References of 40 message ids, on
lines of 50 characters, came back as a line of 1562; a Subject of 30 encoded words as one of
1778; a To of 40 addresses as one of 1513. What `MailSender` and `SMTPSubmissionClient` send
of an `EMail` is its `ToText` - a message read and sent on has lines a relay cuts, wraps or
refuses; the read receipt of K-15 is one. Tests:
`A_folded_field_is_written_back_on_lines_of_at_most_998_characters` - References, a Subject in
encoded words, To; guard: `A_field_read_by_EMail_Parse_is_written_back_with_what_it_says` - on
one line and folded.

Fixed: `ToText` writes the header section of a parsed e-mail as it was written, on the lines
each field was folded onto; a built e-mail is written from its fields as before.

### E-33
**Closed** in [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) (`bbb000ca`). **`EMail.Parse` and `ToText` kept one field of each name, in an order of their own**
(`EMail/EMail.cs:85`: the fields in a `ConcurrentDictionary<String, String>`; `:126`,
`headers.TryAdd(...)`: a second field of a name is dropped; `:721`, `ToText`: the fields in
the order of the dictionary). RFC 5322 §3.6: trace, comments, keywords and optional-field may
occur from 0 to "unlimited" times; "header fields SHOULD NOT be reordered when a message is
transported or transformed", and "the trace header fields and resent header fields MUST NOT be
reordered". RFC 5321 §4.4: "An Internet mail program MUST NOT change or delete a Received: line
that was previously added to the message header section." Of two Received fields one came
back; of two Comments and two Keywords one each, Keywords first; of two `X-Tag` one; and
From, To, Subject, Date, Message-ID came back as Message-ID, From, Subject, To, Date. K-10
gave the read receipt the header section as it was written; what `ToText` writes - and
`MailSender` sends - of a message read with `EMail.Parse` is still this. Tests:
`EMail_Parse_and_ToText_keep_every_field_in_its_order` - two Received fields, two Comments and
two Keywords, an optional field twice, five fields of one each; guard:
`Every_field_of_one_each_is_written_back` - all five, whatever the order.

Fixed: the fields are a list, every one in its order - a field asked for by name is the first
of it - and `ToText` writes a parsed header section line for line, without the lines of a Bcc
field where it is not to be written.

### E-34
**Closed** in [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) (`b191bcae`). **Under the Turkish or the Azerbaijani culture `EMail.Parse` read no Message-ID, and
a field asked for by name was not found in another case** (`EMail/EMail.cs:132`:
`switch (kvp.Key.ToLower())`, the lower case of the current culture; `:143`: `case
"message-id"`; `:348`, `GetEMailHeader`: `StringComparison.CurrentCultureIgnoreCase`). Under
tr-TR and az-Latn-AZ the lower case of "I" is "ı", the dotless i, and "i" and "I" are no pair
of cases: "Message-ID" in lower case is "message-ıd", no case of the switch. RFC 5322 §3.6.4:
`message-id = "Message-ID:" msg-id CRLF`; §3.6.8: `field-name = 1*ftext`; RFC 5234 §2.3: "ABNF
strings are case insensitive and the character set for these strings is US-ASCII". A message
with "Message-ID: <orig-1@example.com>" - the spelling of the RFC - or "MESSAGE-ID:" had no
`MessageId`; one with "importance: high" or "X-PRIORITY: 1" was of normal importance. Under
de-DE, en-US and the invariant culture every one is read. Tests:
`EMail_Parse_reads_the_Message_ID_under_every_culture` - Message-ID and MESSAGE-ID under tr-TR,
Message-ID under az-Latn-AZ; `A_field_is_found_by_its_name_in_any_case_under_every_culture` -
importance, X-PRIORITY under tr-TR; guard:
`Fields_are_read_by_their_names_in_any_case_under_other_cultures` - de-DE, en-US, invariant.

Fixed: field names are lowered with `ToLowerInvariant()` and compared `OrdinalIgnoreCase`, in
`EMail` and `AbstractEMail` and in the "content" filters of `EMailBodypart`, under every
culture.

### E-35
**Closed** in [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) (`b191bcae`). **`SimpleEMailAddress` took two local-parts that differ in case alone for one
mailbox, and under the Turkish culture two domains that differ in case alone for two**
(`EMail/Helpers/SimpleEMailAddress.cs:379`, `Equals`: `Value?.ToLower().Equals(...)`, the whole
address in the lower case of the current culture, and with it `==` at `:242`; `:348`,
`CompareTo`: `StringComparison.OrdinalIgnoreCase`, the whole address; `:392`, `GetHashCode`:
`Value.GetHashCode()`, the address as written). RFC 5321 §2.4: "The local-part of a mailbox
MUST BE treated as case sensitive. Therefore, SMTP implementations MUST take care to preserve
the case of mailbox local-parts. In particular, for some hosts, the user "smith" is different
from the user "Smith"." "Mailbox domains follow normal DNS rules and are hence not case
sensitive." `Smith@example.com` and `smith@example.com` were `==`, `Equals` and `CompareTo` 0;
under tr-TR and az-Latn-AZ `bob@MAIL.EXAMPLE` and `bob@mail.example` were not `==` - "MAIL" in
lower case is "maıl" - while `CompareTo` said 0; and under every culture the two had different
hash codes, so a `HashSet` held both, though `Equals` took them for one. Tests:
`Local_parts_differing_in_case_are_two_mailboxes` - Smith, ALICE;
`Domains_differing_in_case_are_one_mailbox_under_every_culture` - tr-TR, az-Latn-AZ;
`One_mailbox_has_one_hash_code`; guard:
`One_mailbox_is_equal_to_itself_and_to_its_domain_in_another_case` - de-DE, en-US, invariant.

Fixed: `Equals` and `==` compare the local-part ordinally and the domain `OrdinalIgnoreCase`;
`GetHashCode` hashes the same two, and `CompareTo` is 0 exactly when `Equals` is true.

### E-36
**Closed** in [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) (`aff1427b`). **`ListId` took two List-Id fields whose identifiers differ in case alone, or whose
names differ, for two lists** (`EMail/Helpers/ListId.cs:327`, `Equals`: `String.Equals(Value,
ListId.Value, StringComparison.Ordinal)` - `Value` is the name and the identifier, "Name <id>";
and with it `==` at `:174`; `:298`, `CompareTo`: `Value.CompareTo(...)`, under the current
culture; `:346`, `GetHashCode`: `Value.GetHashCode()`). RFC 2919 §6: "There is only one
operation defined for list identifiers, that of case insensitive equality (See Section 3.4.7.,
CASE INDEPENDENCE [RFC822])"; "The comparison operation MUST ignore any part of the List-Id
header outside of the angle brackets". `<dev.lists.example.org>` and
`<Dev.Lists.EXAMPLE.org>` were not `==`, not `Equals`, `CompareTo` not 0, two hash codes and two
entries of a `HashSet` - under the invariant culture, en-US and tr-TR; so were "Hermod
developers <dev.lists.example.org>" and "<dev.lists.example.org>", and the same identifier
under another name. Tests: `List_identifiers_differing_in_case_are_one_list` - invariant,
en-US, tr-TR; `The_name_outside_the_angle_brackets_is_not_compared` - with no name, with another
name; guard: `One_list_is_one_list_and_two_are_two` - invariant, de-DE, tr-TR.

Fixed: `Equals`, `CompareTo` and `GetHashCode` take the identifier alone, `OrdinalIgnoreCase`;
`<` and `>` go through `CompareTo`.

### E-37
**Closed** in [Vanaheimr/Hermod#473](https://github.com/Vanaheimr/Hermod/pull/473) (`aff1427b`). **The operators `<`, `<=`, `>` and `>=` of `SimpleEMailAddress` compared under the
current culture** (`EMail/Helpers/SimpleEMailAddress.cs:272`, `:287`, `:302`, `:317`:
`Value.CompareTo(...)`, `String.CompareTo` - a comparison of the culture, not the `CompareTo`
of the address; E-35 made `==`, `Equals`, `CompareTo` and `GetHashCode` agree, and left these).
RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive", "Mailbox
domains follow normal DNS rules and are hence not case sensitive." `bob@MAIL.EXAMPLE` and
`bob@mail.example` are one mailbox, `==` and `CompareTo` 0 - and `>` was true, `<=` false,
under the invariant culture, en-US and de-DE. `Smith@example.com` is less than
`smith@example.com` by `CompareTo`, and was greater by `>`; `bo\u00ADb@example.com` and
`bob@example.com` are two mailboxes, and were both `<=` and `>=` each other, a SOFT HYPHEN
having no weight. Tests: `One_mailbox_is_neither_less_nor_greater_than_itself` - invariant,
en-US, de-DE; `Two_mailboxes_are_ordered_by_the_operators_as_by_CompareTo` - Smith/smith,
a SOFT HYPHEN; guard: `The_operators_order_mailboxes_of_other_names` - invariant, en-US, tr-TR.

Fixed: `<`, `<=`, `>` and `>=` go through `CompareTo`.

### E-38
**Closed** in [Vanaheimr/Hermod#476](https://github.com/Vanaheimr/Hermod/pull/476) (`3f5d8fd9`). **RFC 2231 section numbers with a leading zero or a sign were read as sections**
(`EMail/Mime/MimeContentType.cs:96`: `Int32.TryParse(index, out var number)`,
`NumberStyles.Integer`; `:100`: `parts[number] = (value, encoded)` - a later section of the same
number takes the place of an earlier one). RFC 2231 §3: "The asterisk character ("*") followed by
a decimal count is employed to indicate that multiple parameters are being used to encapsulate a
single parameter value. The count starts at 0 and increments by 1 for each subsequent section of
the parameter value. Decimal values are used and neither leading zeroes nor gaps in the sequence
are allowed"; `initial-section := "*0"`, `other-sections := "*" ("1" / "2" / ... / "9") *DIGIT`.
`filename*0="report.pdf"; filename*00="evil.exe"` - and the same with `*-0` - gave the file name
"evil.exe", where a reader of the grammar has "report.pdf"; `title*0="a"; title*01="b"` and
`title*0="a"; title*+1="b"` gave "ab", not "a". Tests:
`A_section_number_outside_the_grammar_names_no_section` - `*01`, `*+1`, `*00`, `*-0`; guard:
`Sections_numbered_as_the_grammar_has_them_are_joined` - `*0` and `*1`, `*0` to `*10`, `*1`
before `*0`.

Fixed: a section number is "0", or a digit 1 to 9 and more digits; a name with anything else
after its asterisk names no section.

### E-39
**Closed** in [Vanaheimr/Hermod#478](https://github.com/Vanaheimr/Hermod/pull/478) (`396eb4ae`). **A Date in digits of another script made `MimeDate.TryParse` throw, and with it the
readers of the whole message** (`EMail/Mime/MimeDate.cs:46`: `Time = new (@"^(\d{1,2}):(\d{2})(?::(\d{2}))?$")`,
`:47`: `Offset = new (@"^([+-])(\d{2}):?(\d{2})$")`, without `RegexOptions.ECMAScript`, so `\d`
is every decimal digit of Unicode; `:94` to `:96` and `:104`: `Int32.Parse` of what matched,
which takes the ASCII digits alone). `Thu, 10 Dec 2026 ١٠:٣٠:٠٠ +0000` - the time in
Arabic-Indic digits, and the same in Extended Arabic-Indic, Devanagari and fullwidth digits, or
the zone `+٠١٠٠` - throws a FormatException out of a method named TryParse.
`MimeMessage.Parse` (`EMail/Mime/MimeMessage.cs:432`) and `EMail.Parse` (`EMail/EMail.cs:144`,
`:179`) call it for the Date field and throw too: a message a stranger writes cannot be read at
all. Hermod's server meets it when it answers a read receipt request
(`MailStorage/MdnGeneratingMailStorage.cs:159`: `EMail.Parse`; the exception is caught at `:95`),
and sends no MDN. RFC 5322 §3.3: `time-of-day = hour ":" minute [ ":" second ]`, `hour =
2DIGIT / obs-hour`, `zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone`; §4.3: `obs-hour = [CFWS]
2DIGIT [CFWS]`; RFC 5234 Appendix B.1: `DIGIT = %x30-39`. A Date in other digits is no
date-time: TryParse should answer false, and the message be read with no date, as one whose Date
is no date is. Tests: `A_date_with_digits_other_than_ASCII_is_no_date_and_the_message_is_read`
- five cases; guard: `A_date_in_ASCII_digits_is_read` - two cases.

Fixed: a Date with a digit of another script outside its comments is no date-time - TryParse
answers false, and the message is read with no date; the regexes match `[0-9]`.

### E-40
**Closed** in [Vanaheimr/Hermod#480](https://github.com/Vanaheimr/Hermod/pull/480) (`71eff405`). **A Content-ID that ended in a line feed passed for a msg-id, and went into the header
with it** (`EMail/Mime/MimeEntity.cs:258`: `MsgIdText`, `^...$` - and `$` matches before a final
line feed too; `:245`: `CheckContentId(ContentId.Trim().Trim('<', '>'))`, so the line feed before
the closing angle bracket is the last character left; `:285`: `Content-ID: <{ContentId}>`).
`new MimeAttachment(..., ContentId: "<logo@example.org\n>")` writes `Content-ID:
<logo@example.org`, a bare LF and `>` into the header of the part; `<logo@[192.0.2.1]\n>` and
`logo@example.org\n>` alike. A space or a CR in the same place is refused with an
ArgumentException (E-20); a line feed is not. RFC 5322 §2.2: "A field body MUST NOT include CR
and LF except when used in "folding" and "unfolding""; RFC 2045 §7: `id := "Content-ID" ":"
msg-id`; RFC 5322 §3.6.4: `msg-id = [CFWS] "<" id-left "@" id-right ">" [CFWS]`. Tests:
`A_Content_ID_with_a_line_feed_puts_no_line_feed_into_the_header` - three cases; guard:
`A_Content_ID_with_white_space_around_it_is_written_without`.

Fixed: the check runs from `\A` to `\z`; such a Content-ID is refused with an
ArgumentException, as one with a CR is.

### E-41
**Closed** in [Vanaheimr/Hermod#487](https://github.com/Vanaheimr/Hermod/pull/487) (`056d0994`). **Whom an answer goes to was found with the local-parts of the mailboxes compared
without case** (`EMail/Mime/MailReplies.cs:300` and `:301`: one's own addresses and the From of
the message as `ToLowerInvariant()`; `:333`: the recipients told apart the same way). RFC 5321
§2.4: "the local-part of a mailbox MUST BE treated as case sensitive"; RFC 5322 §3.6.3: "In the
absence of the "Reply-To:" field, replies SHOULD by default be sent to the mailbox(es) specified
in the "From:" field". A reply to all to a message to `Smith@example.org` and `smith@example.org`
went to the first of them only, in To as in Cc. For one whose own address is `alice@example.org`,
a message from `Alice@example.org` was one's own: the reply went to `bob@example.org`, to whom it
was sent, not to its author; and a reply to all left `Alice@example.org` out as one's own.
Tests: `An_answer_goes_to_each_mailbox_whose_local_part_differs_in_case` (AnswerTests) - four
cases; guards: the same test - a recipient named twice with its domain in another case gets the
reply once, one's own address with its domain in another case is left out, and one's own
message so written is answered where it went.

Fixed: `Addressing` compares mailboxes by the local-part as it is and the domain in lower case,
as `SimpleEMailAddress` does: both get a reply to all, and the reply to Alice goes to Alice.

### E-42
**Closed** in [Vanaheimr/Hermod#491](https://github.com/Vanaheimr/Hermod/pull/491) (`3b0b23eb`). **A display name in quotes lost what it held in parentheses** (`EMail/Mime/MailboxAddress.cs:177`
to `:183`: `DisplayName` takes the quotes and their backslashes away first; `:189`: then
`MailAddressParser.StripComments` drops whatever stands in parentheses - by then nothing tells
the parentheses of a comment from those that were inside the quotes). RFC 5322 §3.2.2: "Strings
of characters enclosed in parentheses are considered comments so long as they do not appear
within a "quoted-string""; §3.2.4: `qtext = %d33 / %d35-91 / %d93-126`, "(" and ")" among it;
§3.4: `display-name = phrase`, `word = atom / quoted-string`. `"Smith (Sales)"
<smith@example.org>` was named "Smith", `"Smith, John (Jr.)"` "Smith, John", and `"(none)"`
nobody at all - in `MimeMessage.From`, in `EMail.Parse` (whose mailboxes are `MailboxAddress`'s)
and in the To of a reply that `MailReplies.Addressing` builds from them. Only where a quoted
backslash-quote happened to come before the parentheses (`"5\" (screen)"`) did the name keep
them. Tests: `A_display_name_keeps_the_parentheses_its_quotes_hold` (MimeHeaderTests) - four
cases; guards: the same test - a comment after an unquoted name, and after a quoted one, is no
part of the name, and the name with a quoted backslash-quote keeps its parentheses.

Fixed: `DisplayName` drops the comments first, with `StripComments`, which knows where a
quoted-string begins and ends, and takes the quotes away afterwards: `"Smith (Sales)"` is
Smith (Sales), and a comment after the name, quoted or not, is still no part of it.

### E-43
**Closed** in [Vanaheimr/Hermod#497](https://github.com/Vanaheimr/Hermod/pull/497) (`b708945f`). **The description of a List-Id kept the quotes of its words when it had more than
one** (`EMail/Helpers/ListId.cs:141`: the quotes are taken away only when the whole description
begins and ends with one - `name[1..^1]` - and then from its two ends, whatever lies between).
RFC 2919 §3: `list-id-header = "List-ID:" [phrase] "<" list-id ">" CRLF`, and "any MUA that
intends to make use of the description should be prepared to properly parse and decode any
encoded strings or other legal phrase components". RFC 5322 §3.2.5: `phrase = 1*word /
obs-phrase`, `word = atom / quoted-string` - a phrase of several words, any of them in quotes,
whose quotes are no part of what it says. `ListId.Parse` and `MimeMessage.ListId` read
`Sales "EU" <sales.eu.example.org>` as the description `Sales "EU"`, `"Sales" EU` as `"Sales" EU`,
and `"Sales" "EU"` as `Sales" "EU` - where `MailboxAddress` reads the same phrase as a display
name `Sales EU`. Tests: `The_description_of_a_list_is_its_phrase_as_a_person_reads_it`
(MimeHeaderTests) - four cases, each read by `ListId.Parse` and by `MimeMessage`; guards: the
same test - the two examples of RFC 2919 §3 with a description, a quoted-pair in one quoted
string, and parentheses in one.

Fixed: `ListId.TryParse` takes away the quotes of every word of the description, as
`MailboxAddress` does for a display name - the loop is one method now,
`MailboxAddress.Unquote` - and decodes the encoded words after that, so that a quote one of
them stands for stays. `"Sales" "EU"`, `Sales "EU"` and `"Sales" EU` are `Sales EU`;
parentheses outside quotes stay, since RFC 2919 §3 allows no comments around its tokens.

### E-44
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**A list whose List-Post has a percent-encoded domain is not answered to**
(`EMail/Mime/MailReplies.cs:205`: an address that is not ASCII after decoding is none, as this writer writes
none). The answer to the list goes to the author then, and to the author only (`Addressing`, `ReplyKind.List`).
RFC 6068 §2: "When the internationalized domain name is used to compose a message, the name MUST be
transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where
appropriate" - in A-labels it is an address this writer writes. And `EMail/Builder.cs:460` writes such a
List-Post: "URI producers SHOULD provide these domain names in the IDNA encoding, rather than
percent-encoded" (§2), a SHOULD. Tests: `An_answer_to_a_list_goes_to_its_domain_in_A_labels`,
`List_Post_is_written_with_its_domain_in_A_labels`, one case each. Guards: their other cases, with the domain
in A-labels.

Fixed: with R-26: the domain is in A-labels when it is read, and when List-Post is written.

### E-45
**Closed** in [Vanaheimr/Hermod#592](https://github.com/Vanaheimr/Hermod/pull/592) (`614e09ec`).
**In an answer, one mailbox is two when its domain is written in both forms**
(`EMail/Mime/MailReplies.cs:354`: the domain in lower case, and no more). RFC 5890 §2.3.2.4: "If the A-labels
are equal in a case-independent comparison, then the labels are considered equivalent, no matter how they are
represented"; RFC 5322 §3.6.3 has no requirement on who is left out of a reply. A reply to all goes to oneself,
a reply to one's own message goes to oneself and not to where the message went, and a recipient named twice is
there twice. `MimeMessageBuilder` and the envelope take the two for one (`Idna.MailboxKey`). Test:
`An_answer_takes_a_domain_in_both_forms_for_one`, three cases. Guards: those of E-41.

Fixed: `MailReplies` asks `Idna.MailboxKey`, as the builder and the envelope do.

### E-46
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Text that looks like an encoded word is written as it is** (`EMail/Mime/MimeEncoding.cs:286`, the
Subject, and `:387`, a display name: what is US-ASCII is written raw). RFC 2047 §7: a program that composes mail
"MUST ensure that any string of non-white-space printable ASCII characters within a '*text' or '*ctext' that
begins with "=?" and ends with "?=" be a valid 'encoded-word'", and "any 'word' within a 'phrase' that begins
with "=?" and ends with "?=" must be a valid 'encoded-word'".

A subject about encoded words, "How to write =?UTF-8?Q?=C3=A4?= in a subject", is "How to write ä in a subject"
for who reads it, and "=?foo?=" is an encoded word that is none. Written in encoded words, the text is read as
it was given. Tests: `A_subject_that_looks_like_an_encoded_word_is_read_as_it_was_written`, three cases,
`A_display_name_that_looks_like_an_encoded_word_is_read_as_it_was_written`, two. Guards: text with "=?" or "?="
alone.

Fixed: text a reader would take for an encoded word is written in encoded words itself.

### E-47
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A folded header may have a line of white space and nothing else** (`EMail/Mime/MimeEncoding.cs:286`:
the text is split at every space, so two spaces in a row have an empty word between them; `:244` breaks the line
before it). RFC 5322 §3.2.2: FWS = ([*WSP CRLF] 1*WSP) / obs-FWS - a line of white space between two others is
obs-FWS = 1*WSP *(CRLF 1*WSP) (§4.2), and §4 has obsolete forms that "MUST NOT be generated". A reader that
trims its lines takes such a line for the end of the header, and the fields after it for text.

It takes a Subject with a space at its end that does not fit the line, two spaces at the fold, or many. Test:
`No_line_of_a_folded_subject_is_white_space_alone`, three cases. Guards: two spaces in a short line, one space
between two long words.

Fixed: white space beyond the one space between two words stays with the word after it, so that no line has
white space alone.

### E-48
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**An address that is no addr-spec is written** (`EMail/Mime/MimeEncoding.cs:85`: the pattern takes any
dots, in the local-part and in the domain). RFC 5322 §3.4.1: addr-spec = local-part "@" domain, local-part =
dot-atom / quoted-string / obs-local-part; §3.2.3: dot-atom-text = 1*atext *("." 1*atext) - "john..doe" is no
dot-atom and no obs-local-part. There are such mailboxes: in quotes, "john..doe"@example.org, the address is
right, and names the same one. For john@example..org there is no right form.

The builder refuses other addresses that are none, with an exception. Test:
`An_address_is_written_as_an_addr_spec_or_refused`, four cases. Guards: john.doe@example.org and one with all
kinds of atext.

Fixed: such a local-part is written in quotes, `"john..doe"@example.org`, and a domain with an empty label is
refused.

### E-49
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A quotation mark in a comment swallows the mailbox after it** (`MailAddressParser.cs:199`,
`SplitTopLevel`: a quotation mark opens a quoted-string in a comment, too, and "\(" a comment in the comment;
`MailboxAddress.ParseList` splits with it). RFC 5322 §3.2.2: ctext = %d33-39 / %d42-91 / %d93-126, the quotation
mark, %d34, among it, and ccontent = ctext / quoted-pair / comment.

`To: joe@example.org (6'2" tall), bob@example.org` names one recipient for `MimeMessage`, "joe@example.org ,
bob@example.org", and none for `EMail` - a reply to all reaches neither. `MailAddressParser.ParseAddressList`
takes the comments out first and has both, so a From of two mailboxes is two for the DMARC check and one for
whoever reads the message. Tests: `Two_recipients_are_two_whatever_a_comment_holds`, three cases,
`A_From_of_two_mailboxes_is_two_for_the_reader_too`. Guards: the other cases - "\)", two quotation marks, a
comma, a comment and an address in the comment.

Fixed: `SplitTopLevel` reads a comment as `StripComments` does: a quotation mark is text in it, and "\(" one
character.

### E-50
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The name in a comment is not what the comment holds** (`EMail/Mime/MailboxAddress.cs:285`,
`FirstComment`, knows neither quoted-strings nor quoted-pairs, and `:150` reads the comment as a phrase, whose
quotation marks go). RFC 5322 §3.2.2: "the comment is what is contained between the two parentheses", and "the
"\" in any quoted-pair" is not part of it. "joe@example.org (Joe \(JM\) Doe)" is named "Joe \", "(6'2" tall)" is
"6'2 tall" - and "a(b)c"@example.org, an address in quotes without any comment, is named "b".

RFC 5322 §3.4 has the name in the comment as an old convention, no requirement: what is asked here is only that
the comment is read right. Test: `The_name_in_a_comment_is_what_the_parentheses_enclose`, four cases. Guards: a
plain name, and one in an encoded word.

Fixed: the comment is read with its quoted-pairs and its quotation marks, and what stands in a quoted-string is
none.

### E-51
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**An answer to a message with an unusual Message-ID cannot be written**
(`EMail/Mime/MailReplies.cs:146` takes the id as it is, `EMail/Mime/MimeMessageBuilder.cs:213` throws for it).
RFC 5322 §3.6.4: "The "In-Reply-To:" field will contain the contents of the "Message-ID:" field of the message
to which this one is a reply" - and msg-id = [CFWS] "<" id-left "@" id-right ">" [CFWS]. An id without an "@",
with a space or in UTF-8 is none, and programs write such ids.

The builder is right not to write it. But with it the whole answer is refused, and one id in References, from
some message long ago in the thread, is enough. Test: `A_message_can_be_answered_whatever_its_Message_ID_is`,
five cases. Guards: ordinary ids, and no Message-ID.

Fixed: an id that is no msg-id is left out of In-Reply-To and References, and the answer is written.

### E-52
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A zone beyond +1400 makes the date unreadable** (`EMail/Mime/MimeDate.cs:149`: a `DateTimeOffset`
has no offset of more than 14 hours, and the exception is taken for a date that is none). RFC 5322 §3.3: zone =
(FWS ( "+" / "-" ) 4DIGIT) / obs-zone, and of the digits "the last two digits of the zone MUST be within the
range 00 through 59", no more. There is no such place on earth, but the time is as clear as any other. Test:
`A_date_with_a_zone_of_more_than_14_hours_is_a_date`, two cases. Guards: +1400 and -1200.

Fixed: the date is given in UTC where the zone has more than 14 hours.

### E-53
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A multipart with 8-bit data in it says it is 7bit** (`EMail/Mime/MimeEntity.cs:374`: a multipart
writes its Content-Type and nothing else). RFC 2045 §6.1: ""Content-Transfer-Encoding: 7BIT" is assumed if the
Content-Transfer-Encoding header field is not present", §6.2: "Labelling unencoded data containing 8bit
characters as "7bit" is not allowed, nor is labelling unencoded non-line-oriented data as anything other than
"binary" allowed". The attached message is labelled right; the multipart it is in, and the message itself, are
not.

Test: `A_multipart_is_labelled_as_what_is_in_it`, three cases: an 8-bit message, the same in a multipart of the
multipart, a message with a line of 1200 characters. Guard: a 7-bit one.

Fixed: a multipart has the transfer encoding of the most demanding of its parts.

### E-54
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Any octet above 127 in the header makes an attached message message/global**
(`EMail/Mime/MimeEntity.cs:504`). RFC 6532 §3.7 has the type for a message that "contains 8-bit UTF-8 header
values as specified in this document". A subject in ISO-8859-1 is wrong in every kind of message, and no UTF-8.
A server without SMTPUTF8 is not given the message that carries it, for no reason. `DsnGenerator` and the
outbound client make the difference already (`MimeMessage.HasUtf8InPartHeaders`). Test:
`A_message_with_a_header_in_ISO_8859_1_is_no_message_global`, one case. Guard: the same in UTF-8.

Fixed: only UTF-8 in the header makes it message/global.

### E-55
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A From without a mailbox makes the message unreadable** (`EMail/EMail.cs:137`: where
`MailboxAddress` finds none, `EMailAddress.Parse` reads the value again and throws). RFC 6854 §2.1 has From as
"a comma-separated list of one or more addresses (either mailbox or group syntax)", and a group may be empty:
`From: The automatic system:;`. The property `From` may be null, and says so. Who calls `EMail.Parse` gets an
exception for the whole message; the server's automatic read receipts catch it, and send none. Test:
`A_message_is_read_when_its_From_names_no_mailbox`, two cases, the other a From that is none at all. Guards: an
empty From, a mailbox, a group with one.

Fixed: `From` is null, and the rest of the message is read.

### E-56
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The last part of a multipart that is not closed is lost** (`EMail/Helpers/EMailBodypart.cs:196`: a
part is kept when the delimiter line after it is read, and not without one). RFC 2046 §5.1.2: "an improperly
truncated "multipart" entity may not have any terminating boundary marker. It is essential that such entities be
handled correctly when they are themselves imbedded inside of another "multipart" structure. MIME
implementations are therefore required to recognize outer level boundary markers at ANY level of inner nesting."
For the outermost multipart there is no such requirement; `MimeMessage` reads the last part of both. Tests:
`The_last_part_of_an_inner_multipart_that_is_not_closed_is_read`,
`The_last_part_of_a_truncated_message_is_read`, one case. Guard: the same, closed.

Fixed: what follows the last delimiter line is the last part, closed or not.

### E-57
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**What comes after the end of a multipart is read as parts of it**
(`EMail/Helpers/EMailBodypart.cs:194`: the closing delimiter line ends a part as any other does). RFC 2046
§5.1.1: it is "a distinguished delimiter that indicates that no further body parts will follow", and
"implementations must ignore anything that appears before the first boundary delimiter line or after the last
one". A part after the end is there for `EMail` and for no other reader - a scanner that reads the message as
the RFC has it never saw it. Test: `Nothing_after_the_closing_delimiter_is_a_part`, one case. Guards: an
epilogue without a delimiter line, and none.

Fixed: nothing is read as a part after the closing delimiter line.

### E-58
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The parts of a digest are text** (`EMail/Helpers/EMailBodypart.cs:171`, which also writes
"text/plain" into the header of the part). RFC 2046 §5.1.5: "in a digest, the default Content-Type value for a
body part is changed from "text/plain" to "message/rfc822"". `MimeMessage` has it. Test:
`A_part_of_a_digest_is_a_message_by_default`, one case. Guard: a part that says it is text/plain.

Fixed: the default type of a part is message/rfc822 in a digest.

### E-59
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A Content-Description is written as it is given** (`EMail/AbstractEMail.cs:154`). RFC 2045 §8: "The
description is presumed to be given in the US-ASCII character set, although the mechanism specified in RFC 2047
may be used for non-US-ASCII Content-Description values"; RFC 5322 §2.2: "A field body MUST NOT include CR and
LF except when used in "folding" and "unfolding"". A description that comes from a file name or a form can add
fields to the part. `MimeMessageBuilder` encodes the one, and refuses the other. Test:
`A_Content_Description_is_written_in_US_ASCII_and_in_its_field`, two cases. Guard: one in US-ASCII.

Fixed: the description is written in encoded words where it is not US-ASCII, and a line break in it is refused
with an `ArgumentException`.

### E-60
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A second text of a multipart/mixed is offered to nobody** (`EMail/Mime/MimeMessage.cs:450`: a text
without a file name is no attachment, and the body is the first one). RFC 2049 §2 (6), of a mail user agent that
is MIME-conformant: "Recognize the mixed subtype. Display all relevant information on the message level and the
body part header level and then display or offer to display each of the body parts individually." RFC 2046
§5.1.3: its "body parts are independent". The footer a mailing list puts after a message is such a text, and so
is what somebody wrote below a picture. With a file name it is listed. Test:
`Every_text_of_a_multipart_mixed_is_shown_or_listed`, five of seven cases. Guards: the other two, and
`The_versions_of_one_text_are_not_listed_beside_it`.

Fixed: `Attachments` has such a text, unless it is the body, a version of it, or a resource of another part.

### E-61
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The file name of an attachment comes with its directories** (`EMail/Mime/MimeMessage.cs:102`). RFC
2183 §2.3: "The receiving MUA SHOULD NOT respect any directory path information that may seem to be present in
the filename parameter. The filename should be treated as a terminal component only." A SHOULD NOT, and §5 names
the hazard: who joins the name with a directory writes `../../etc/passwd` somewhere else, and with an absolute
name `Path.Combine` leaves the directory out altogether. Nothing in the documentation of `FileName` warns of it.
Test: `The_file_name_of_an_attachment_is_a_terminal_component`, five of eight cases. Guards: the other three -
an ordinary name, one that begins with a dot, none.

Fixed: `FileName` is the last component alone, without control characters, and null for a name of dots. The
separators of every system count.

### E-62
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The parts of a parsed message are written anew** (`EMail/Helpers/EMailBodypart.cs:240`, and
`Tools.TryParseMail` before it). Of the header of a part only the fields whose names begin with "Content-" are
kept, in lines of their own, and what follows the last delimiter is gone. RFC 1847 §2.1: "The entire contents of
the multipart/signed container must be treated as opaque while it is in transit from an originator to a
recipient."

`MailSender` and `SMTPSubmissionClient` send what `EMail.ToText` writes: a signed message that was read and is
sent on has a signature that does not verify. Test: `The_parts_of_a_message_are_written_back_as_they_were_read`,
four of seven cases. Guards: the other three.

Fixed: a part that was read is written as it was read, its header fields and what follows its last part
included, as long as nobody changed it.

### E-63
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A line that is no header field takes the body away** (`EMail/Tools.cs:92`: `Splitted[1]` of a line
without a colon throws, and the catch around it gives back nothing at all). RFC 5322 §2.1: "The body is simply a
sequence of characters that follows the header section and is separated from the header section by an empty
line". How such a line is to be read no RFC says; `MimeMessage` passes over it and has everything else. Test:
`A_line_that_is_no_header_field_does_not_take_the_body_away`, in the header of the message and of a part. Guard:
a message without one.

Fixed: such a line is passed over, with the lines that continue it.

### E-64
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`ToText(IncludeBcc: false)` leaves `Resent-Bcc` in** (`EMail/EMail.cs:782`: `IsBcc` knows one name).
RFC 5322 §3.6.6: "The "Resent-To:", "Resent-Cc:", and "Resent-Bcc:" fields function identically to the "To:",
"Cc:", and "Bcc:" fields, respectively, except that they indicate the recipients of the resent message"; and
Bcc, §3.6.3, "contains addresses of recipients of the message whose addresses are not to be revealed to other
recipients of the message".

`MailSender` and `SMTPSubmissionClient` send this text to all of them. Test:
`The_blind_copies_are_not_in_what_is_sent`, two of four cases. Guards: `Bcc` itself, and `Resent-To`.

Fixed: `Resent-Bcc` is taken out as `Bcc` is, in any case.

### E-65
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The names of the builder's header fields are compared with their case** (`EMail/Builder.cs:62`, a
`ConcurrentDictionary` with the default comparer). RFC 5322 §3.6 has one `Subject`, one `From`, one `Date` and
one `Message-ID` in a message, and a name is the same one in any case (RFC 5234 §2.3: "ABNF strings are case
insensitive"). Who sets "subject" by `SetEMailHeader` has a message with two; who sets "bcc" has one that names
the blind copies to all recipients, since only "Bcc" is taken out (§3.6.3: "not to be revealed to other
recipients"). Tests: `A_field_set_by_its_name_is_written_once`, `A_Bcc_set_by_its_name_is_taken_out`, five
cases. Guards: the names as the builder writes them.

Fixed: both dictionaries compare the names without their case.

### E-66
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Without a date in the builder there is none in the message** (`EMail/Builder.cs:435`). RFC 5322
§3.6: "The only required header fields are the origination date field and the originator address field(s)".
`EMail.Date` is the current time then, and the text that is sent has no field for it. Test:
`A_message_has_a_date(True)`. Guard: a builder that was left alone.

Fixed: without a date in the builder, the Date field has the time of writing, the same as `EMail.Date`.

### E-67
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Values set by name are written raw** (`EMail/Builder.cs:371`). RFC 5322 §2.2: "A field body MUST NOT
include CR and LF except when used in "folding" and "unfolding"", and is "composed of printable US-ASCII
characters as well as the space (SP, ASCII value 32) and horizontal tab (HTAB, ASCII value 9) characters". A
value with CRLF or LF in it ends its field, and what follows is a field of its own - a header injection, when
the value came from a form; one that is not US-ASCII goes out in UTF-8 without SMTPUTF8; one longer than 998
characters is one line (§2.1.1: "MUST be no more than 998 characters"). `Content-Language`, a property, is
written the same way. Tests: `The_value_of_a_field_is_written_in_US_ASCII_and_in_its_field`,
`A_long_value_of_a_field_is_folded`, five cases; to refuse such a value is right as well. Guards: ordinary
values, and one that is folded already.

Fixed: a value is folded, and put into encoded words where it is not US-ASCII. A line break that folds no line
is refused with an `ArgumentException`.

### E-68
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The Message-ID of a message answered is copied whatever it is** (`EMail/Builder.cs:442`). RFC 5322
§3.6.4: `in-reply-to = "In-Reply-To:" 1*msg-id CRLF`. "<a b@example.net>" is none, and "<Jörg@example.net>" is
one only under SMTPUTF8. `MimeMessageBuilder` leaves such an id out. Test: `An_answer_names_msg_ids_only`, two
of four cases. Guards: ordinary ids.

Fixed: an id that is no msg-id is left out.

### E-69
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The transfer encoding of the multipart/mixed is always 7bit** (`EMail/Builder.cs:572`). RFC 2045
§6.2: "The proper Content-Transfer-Encoding label must always be used. Labelling unencoded data containing 8bit
characters as "7bit" is not allowed, nor is labelling unencoded non-line-oriented data as anything other than
"binary" allowed." A multipart holds the octets of its parts. Test:
`A_multipart_has_the_transfer_encoding_of_its_parts`, two of four cases. Guards: 7-bit and base64 parts.

Fixed: the multipart has the transfer encoding of its parts.

### E-70
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`AddAttachment` encodes a message, too** (`EMail/Helpers/EMailBuilderExtentionMethods.cs:80`,
`:125`, `:167`). RFC 2046 §5.2.1: "No encoding other than "7bit", "8bit", or "binary" is permitted for the body
of a "message/rfc822" entity." A reader that follows it shows the base64, or nothing. Test:
`An_attached_message_is_not_encoded`, two cases. Guard: `An_attached_file_is_in_base64`.

Fixed: a message is attached as it is. One that is no UTF-8 is attached as a file, since a body here is lines of
text.

### E-71
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`EMail` reads the whole field as the id** (`EMail/EMail.cs:145`). RFC 5322 §3.6.4: `msg-id = [CFWS]
"<" id-left "@" id-right ">" [CFWS]`, and "the msg-id is what is contained between the two angle bracket
characters". The obsolete forms of §4 "MUST be accepted and parsed by a conformant receiver". `MimeMessage`
reads them. Tests: `A_message_id_is_read_without_what_is_around_it`,
`An_answer_names_the_message_id_it_answers`, four cases each. Guards: ordinary ids, and the MIME reader.

Fixed: the id is read as `MimeMessage` reads it, without comments and white space.

### E-72
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`MimeMessageBuilder` writes the Sender it was given** (`EMail/Mime/MimeMessageBuilder.cs:143`). A
SHOULD - RFC 5322 §3.6.2: "If the originator of the message can be indicated by a single mailbox and the author
and transmitter are identical, the "Sender:" field SHOULD NOT be used." Test:
`The_author_is_not_named_again_as_the_sender`, two of four cases. Guards: another sender.

Fixed: Sender is left out when it is the one author.

### E-73
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The parameters are split before the comments are out** (`EMail/Mime/MimeContentType.cs:260`, which
knows quotation marks but no comments). RFC 2045 §1: comments "have no semantic content and should be ignored
during MIME processing"; RFC 5322 §3.2.2 allows a quotation mark and a semicolon in one. A multipart whose
boundary is hidden is one without parts. Tests: `A_comment_does_not_take_the_charset`,
`A_comment_does_not_take_the_boundary`, `A_comment_does_not_take_the_file_name`, nine cases. Guards: comments
without such a character, and quoted values with a parenthesis.

Fixed: the comments are taken out first, wherever they stand.

### E-74
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The decoder of .NET for "utf-16" is little-endian, whatever the text says**
(`EMail/Mime/MimeCharsets.cs:139`). RFC 2781 §4.3: "All applications that process text with the "UTF-16" charset
label MUST be able to interpret both big-endian and little-endian text", by the first two octets, and without
them it "SHOULD be interpreted as being big-endian". Test: `A_text_in_UTF16_is_read_in_its_byte_order`, three of
five cases. Guards: UTF-16BE and UTF-16LE, which have no mark.

Fixed: the first two octets decide, and without them it is big-endian.

### E-75
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The address is what is between the first "<" and the first ">"**
(`EMail/Helpers/EMailAddress.cs:170`). RFC 5322 §3.4: a mailbox is a name-addr or an addr-spec; §3.2.4:
"Semantically, neither the optional CFWS outside of the quote characters nor the quote characters themselves are
part of the quoted-string". A name that is read with its quotation marks is written with two pairs of them.
`MailboxAddress` reads all of it. Tests: `The_text_of_an_address_is_read_as_a_mailbox`,
`A_name_that_was_read_is_written_as_the_same_name`, ten cases. Guards: plain names and addresses.

Fixed: `EMailAddress.Parse` reads the text as `MailboxAddress` reads a header field.

### E-76
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`EMailAddressList.Parse` and the builder's split the text**
(`EMail/Helpers/EMailAddressList.cs:139`, `EMailAddressListBuilder.cs:156`). RFC 5322 §3.4: `address-list =
(address *("," address)) / obs-addr-list`, and a comma in a quoted-string or a comment separates nothing
(§3.2.2, §3.2.4). "Doe, Jane" in quotation marks is an exception, or a recipient who is none. Test:
`The_text_of_a_list_of_addresses_is_read_as_one`, six of nine cases. Guards: plain lists, and a semicolon
between two addresses, which is no RFC 5322 and was read before.

Fixed: both read an address-list, groups included. A semicolon separates two addresses as before, where it ends
no group.

### E-77
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The whole field is compared** (`EMail/EMail.cs:548`). RFC 2156 Appendix E defines `Importance` in
the notation of RFC 822, where a comment may stand beside the word; RFC 5322 §3.2.2. Test:
`A_comment_does_not_hide_the_importance_of_a_message`, three of seven cases. Guards: the words alone, and one
nobody knows.

Fixed: the comments are taken out before the word is compared.

### E-78
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Only charset and boundary are kept** (`EMail/Helpers/MailContentType.cs:181`). RFC 1847 §2.1:
"Required parameters: boundary, protocol, and micalg", and §2.2 the same without micalg. Who reads such a
Content-Type and writes it has no valid one. Test: `The_parameters_of_a_signed_or_encrypted_multipart_are_read`,
two of three cases. Guard: multipart/mixed.

Fixed: `MailContentType` keeps protocol and micalg, and writes them.

### E-79
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The constructor sets To again for each field** (`EMail/EMail.cs:138`). A SHOULD - RFC 5322 §4.5.3:
"When multiple occurrences of destination address fields occur in a message, they SHOULD be treated as if the
address list in the first occurrence of the field is combined with the address lists of the subsequent
occurrences by adding a comma and concatenating." EMailEnvelop makes its RCPT TO of these lists: who is in the
first To is sent nothing, and nobody is told. Test:
`The_recipients_of_every_destination_field_are_in_the_envelope`, four of five cases. Guard:
`MimeMessage_has_the_recipients_of_every_destination_field`.

Fixed: To, Cc and Bcc have the addresses of every such field.

### E-80
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The same loop** (`EMail/EMail.cs:137`). No requirement: RFC 5322 §3.6 has the field once, and §4.5
leaves open what two of them mean. But one library should have one answer: `EMail.GetEMailHeader("From")`,
`MimeMessage.From` and the DMARC check take the first, and an application that shows `EMail.From` shows the
other one, which nobody has checked. Test: `EMail_has_one_answer_to_a_field_that_is_there_twice`, four cases.

Fixed: of any other field the first counts.

### E-81
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The default of AddAttachment** (`EMail/Helpers/EMailBuilderExtentionMethods.cs:60`). RFC 2046
§4.1.1: "any occurrence of CRLF in MIME "text" MUST represent a line break. Use of CR and LF outside of line
break sequences is also forbidden", and §4.5.1: "The "octet-stream" subtype is used to indicate that a body
contains arbitrary binary data." A reader that believes the type converts line breaks and characters, and the
file is broken. Test: `A_file_that_is_no_text_is_not_attached_as_one`, three of four cases. Guard: a text in
UTF-8.

Fixed: without a type, a file is text/plain when it is text in UTF-8 with lines that end in CR LF, and else
application/octet-stream.

### E-82
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`MailContentType.ToString` writes the name of its enum** (`EMail/Helpers/MailContentType.cs:236`),
though `TryParse` has kept the text. RFC 2045 §5.1: content := "Content-Type" ":" type "/" subtype - without a
"/" it is none, and a reader takes the part for text/plain (§5.2). Tests:
`A_file_of_an_unknown_type_has_a_media_type`, `A_media_type_that_was_read_is_written_as_one`, three of four
cases. Guard: a type it knows.

Fixed: a type that was read is written as it was read, and one of which nothing is known is
application/octet-stream.

### E-83
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**"Invalid email!"** (`EMail/Builder.cs:412`). RFC 5322 §3.6: "The only required header fields are the
origination date field and the originator address field(s). All other header fields are syntactically optional."
A letter to many, none of whom is to know of the others, has blind copies alone; whoever writes one is made to
name somebody in To. Test: `A_message_needs_a_From_and_a_Date_alone`, three of four cases. Guard: a message with
all of them.

Fixed: the builder needs a From alone, and throws an `ArgumentException` without one.

### E-84
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The constructor calls itself once per level** (`EMail/Helpers/EMailBodypart.cs:210`), and a stack
overflow cannot be caught. Some two thousand levels are 135 KB. `MdnGeneratingMailStorage` reads the whole
message before it looks whether a receipt is asked for (`MailStorage/MdnGeneratingMailStorage.cs:159`), so with
`EnableAutoMdn`, which is off by default, one message to a mailbox of the server, without a login, ends the
server; and so it does every application that reads its mail with `EMail.Parse`. `MimeMessage` stops at 32
levels. No requirement names a depth: RFC 2046 §5.1.2 speaks of "ANY level of inner nesting", and RFC 5321 §7.8
of "an application-level denial of service attack". Without the fix: `EnableAutoMdn` off. Test:
`A_deeply_nested_message_does_not_end_the_process`, two of four cases, in a process of its own. Guards: a few
levels, and `The_layers_of_compression_around_a_signature_are_limited`, which has the property of [G-20](#g-20).

Fixed: a multipart more than `MimeMessage.MaxDepth` levels deep, 32, is not split into its parts.

### E-85
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A regular expression looks from every "(" for the ")" that never comes** (`EMail/EMail.cs:183`) -
the same as [E-2](#e-2), in the other parser. 600000 of them take five seconds, twice as many four times that;
and a server with `EnableAutoMdn` reads the message whose header is so long. No requirement; RFC 5322 §3.2.2 has
a comment end. Test: `A_date_of_opening_parentheses_is_refused_in_time`, two seconds. Guard:
`A_date_is_read_whatever_comment_is_behind_it`, three cases.

Fixed: the comments are taken out in one pass, by `MailAddressParser.StripComments`.

### E-86
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A line counts as empty when it is white space** (`EMail/EMail.cs:210`). RFC 5322 §4.2: "a line which
makes up a folded header field could be composed entirely of white space", one of the forms that "MUST be
accepted and parsed by a conformant receiver" (§4); the header section ends at "an empty line (i.e., a line with
nothing preceding the CRLF)" (§2.1). The fields behind it - in the message of Appendix A.6.3 the recipient, the
subject and the date - are gone. Test: `The_message_of_Appendix_A_6_3_is_read`. Guards:
`A_part_with_a_line_of_white_space_in_its_header_is_read`, `A_line_of_white_space_behind_the_header_is_body`.

Fixed: only a line with nothing in it ends the header section.

### E-87
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The pieces are told apart by white space** (`EMail/Mime/MimeDate.cs`; for the submission server
`MessageFields.cs:51`). RFC 5322 §4.3: obs-day = [CFWS] 1*2DIGIT [CFWS], obs-year = [CFWS] 2*DIGIT [CFWS], and
no white space before "GMT"; the obsolete forms "MUST be accepted and parsed by a conformant receiver" (§4).
`21Nov97` is no date, `09:55:06GMT` is midnight, and the server puts the time of the submission in the place of
the first. Tests: `A_date_time_without_the_white_space_the_obsolete_syntax_leaves_out_is_read`, four of seven
cases, `A_Date_of_the_obsolete_syntax_is_kept`, one of two. Guards: the other cases.

Fixed: a letter behind a digit, and a digit behind a letter, begin another word. The submission server takes such
a date as well.

### E-88
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The address is what is behind the ":"** (`EMail/Mime/MailboxAddress.cs:143`), blanks and all. RFC
5322 §4.4: obs-route = obs-domain-list ":", and behind it an addr-spec, which may have CFWS around it. An answer
goes to " joe@example.org". Test: `The_address_behind_a_route_is_the_addr_spec_alone`, three of six cases.
Guards: a route without white space, none.

Fixed: the white space around the address is taken off.

### E-89
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**What is joined from the sections is written over the plain value**
(`EMail/Mime/MimeContentType.cs:126`), also when it is empty. RFC 2231 §3: "The count starts at 0 and increments
by 1 for each subsequent section of the parameter value" - filename*2 alone is no section of anything, and RFC
2183 §2.8 has unrecognized parameters ignored. An attachment with a `filename=` beside it has no name. Test:
`Sections_without_the_first_do_not_take_the_file_name_away`, two cases. Guard:
`Sections_from_the_first_on_are_the_file_name`, three cases.

Fixed: sections are joined when there is one with the number 0. Without it they are no value.

### E-90
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**A comment is taken out and nothing put in its place** (`EMail/Mime/MailboxAddress.cs`). RFC 5322
§3.2.2: "Runs of FWS, comment, or CFWS that occur between lexical tokens in a structured header field are
semantically interpreted as a single space character." `Joe(the)Doe` is JoeDoe. Test:
`A_comment_between_two_words_separates_them`, two cases. Guard: `A_comment_elsewhere_is_read_as_before`, three
cases.

Fixed: a comment leaves a space.

### E-91
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**Every type is** (`EMail/Mime/MimeEntity.cs:327`). RFC 2046 §5.2.1: "No encoding other than "7bit",
"8bit", or "binary" is permitted for the body of a "message/rfc822" entity", and RFC 2045 §6.4 calls it
"EXPRESSLY FORBIDDEN". Who attaches an .eml by the type of its file writes what no reader has to decode;
`MimeAttachedMessage`, which does it right, is another class. Test:
`A_message_attached_as_a_file_is_not_encoded_as_one`. Guard: `A_file_of_any_other_type_is_base64`, two cases.

Fixed: a message attached as a file is written as it is, in 7bit or 8bit. Where that cannot be - a line of more
than 998 octets - it is an application/octet-stream, and so is a multipart.

### E-92
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`Fold` measures the piece without what is put behind it** (`EMail/Mime/MimeEncoding.cs:223`). RFC
2047 §2: "each line of a header field that contains one or more 'encoded-word's is limited to 76 characters".
Test: `A_line_with_an_encoded_word_has_76_characters_with_its_comma`. Guard:
`A_line_with_an_encoded_word_has_76_characters`.

Fixed: the comma behind a piece is counted with it.

### E-93
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The platform is asked for the name, and has fewer** (`EMail/Mime/MimeCharsets.cs:85`). No
requirement: RFC 2049 §2 wants US-ASCII, and of ISO-8859-* its half that is US-ASCII. A text in Windows-31J, a
name of its own for the Shift_JIS of Windows, or in CP936 is read as if it had no charset. Test:
`A_text_is_read_by_every_registered_name_of_its_charset`, six cases. Guard:
`A_text_in_a_charset_named_otherwise_is_read`, four cases.

Fixed: `MimeCharsets` has the names, each with the charset of the platform that has the same characters.

### E-94
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`Convert.FromBase64String` refuses it** (`EMail/Mime/EncodedWords.cs:146`), where a part in base64
is read by a decoder that does not. No requirement: RFC 4648 §3.5: "decoders MAY chose to reject an encoding if
the pad bits have not been set to zero". One of the 115 bounces has such a subject. Test:
`A_base64_word_a_part_in_base64_would_be_read_as_is_read`, two cases. Guards: `What_is_read_already_stays`,
`A_part_in_base64_whose_pad_bits_are_not_zero_is_read`.

Fixed: the pad bits are set to zero before the word is decoded.

### E-95
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`Equals` takes capitals and small letters for the same, by the rules of the current culture, and
`GetHashCode` does not** (`EMail/Helpers/Message_Id.cs:485`). No requirement of an RFC on the comparison; RFC
5322 §3.6.4: "A message identifier pertains to exactly one version of a particular message". A set of the ids
that were seen knows one or does not, as it happens, and two messages whose ids differ in a capital - ids in
Base64 do - are one. Tests: `Two_ids_that_differ_in_a_capital_are_two_ids`, `Equal_ids_have_one_hash`. Guard:
`An_id_is_itself_under_the_Turkish_culture`.

Fixed: both compare the characters as they are. Two ids that differ in a capital are two.

### E-96
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Encoded words are decoded in the value of every parameter** (`EMail/Mime/MimeContentType.cs:121`).
RFC 2047 §5: "An 'encoded-word' MUST NOT be used in parameter of a MIME Content-Type or Content-Disposition
field" - for a file name it is an indulgence, as many programs write them there; a boundary is what it is, and
"=" and "?" are among its characters (RFC 2046 §5.1.1). `MimeMessage` and `EMail` see a multipart without parts,
where a program that takes the boundary as it is sees the attachments: who looks for them with Hermod finds
none. Test: `A_boundary_is_not_decoded`, two of its four cases.

Fixed: encoded words are decoded in `name` and `filename` alone.

### E-97
**Closed** in [Vanaheimr/Hermod#600](https://github.com/Vanaheimr/Hermod/pull/600) (`eec82aa9`).
**Each "Re: " and each name of a list in brackets is taken off by copying the rest**
(`EMail/Mime/MailReplies.cs:99`): 0.5 seconds for 100,000 characters, 2.2 for 200,000, 6.9 for 400,000. No RFC
sets a time; but whoever wrote the message wrote its subject, and RFC 5322 has no limit for the length of a
field. Test: `The_subject_of_a_reply_to_many_Re_is_made_in_time`, two of its four cases.

Fixed: each is taken off where the last one ended, without a copy of the rest.

### E-98
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**`SetEMailHeader` takes any name** (`EMail/Builder.cs:369`): with a line break, a colon, a space or a
letter beside US-ASCII in it. RFC 5322 §2.2: "A field name MUST be composed of printable US-ASCII characters
(i.e., characters that have values between 33 and 126, inclusive), except colon". With a line break, whoever
makes the name makes a field of their own. `MimeMessageBuilder` refuses such a name. Test:
`The_name_of_a_field_is_a_field_name`, six cases. Guard: `A_field_name_is_written_as_it_is`.

Fixed: an `ArgumentException`, as for one that is given with the other header fields.

### E-99
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The id an application gives its message is written as it is** (`EMail/Builder.cs:441`), with a space
or a "<" in it, or in UTF-8. RFC 5322 §3.6.4: msg-id = [CFWS] "<" id-left "@" id-right ">" [CFWS]. An answer
cannot name such a message: its In-Reply-To leaves the id out ([E-68](#e-68)). Test:
`The_Message_ID_of_a_message_is_a_msg_id`, three cases. Guard: `A_msg_id_is_written_as_it_is`.

Fixed: an `ArgumentException`.

### E-100
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**Encoded words and percent-encoded file names are read one `Char` at a time**
(`EMail/Mime/EncodedWords.cs:163`, `EMail/Mime/MimeContentType.cs:235`), and an emoji is two. Neither may have
it in it as it is - RFC 2047 §2 has "Any printable ASCII character other than "?" or SPACE" -, and no RFC says
what a reader makes of it; an accented letter is taken. Tests:
`A_character_in_an_encoded_word_is_taken_as_it_is`,
`A_character_in_a_percent_encoded_file_name_is_taken_as_it_is`; the other four cases are the guards.

Fixed: both halves are taken together.

## Reports that arrive

The reading side of the reports: what Hermod does with the reports other systems send it.
The server reads TLS reports (RFC 8460) when `EnableTlsRptIngestion` is on: `SMTPSession`
hands every locally delivered message with a `TLS-Report-Domain` header or "tlsrpt" in its
Content-Type to `TlsRptIngestor.Ingest` (`SMTPSession.cs:1431`), before it replies to DATA.
`IncomingTlsRptTests` sends the reports over the wire and reads the result from the server's
log and from the reports it keeps. Hermod's server never calls `DmarcReportReader`; an
application that reads its rua mailbox does, so `IncomingDmarcReportTests` calls it the same
way. A test that may overflow the stack runs in a child process of the test assembly
(`IsolatedProcess`, the project's entry point). Hermod has no reader for incoming DSNs -
`BounceInfo` and `BounceType` are used nowhere - so `IncomingDsnTests` tests what the server
does with a DSN that arrives, reads the DSN Hermod writes with the suite's own strict RFC
3464 reader, and tests what `DsnGenerator.StatusOf` takes from a foreign reply.

Covered without a finding: the aggregate report of RFC 7489 Appendix C is read field by
field, plain, gzipped (application/gzip) or in a ZIP; the report Hermod's
`DmarcReportService` writes reads back record for record; a DTD with nested entities
("billion laughs") and an external entity (XXE) are refused and no file is read; a gzip bomb
and a ZIP bomb (256 MiB) stop at the 20 MiB limit, with less than 128 MiB allocated; plain
XML over the limit, truncated gzip, ZIP or XML, a ZIP without .xml and a report without
policy_published are no report, and reading them throws nothing. The TLS-RPT mail of §5.3.1
(multipart/report, a folded Content-Type, base64 application/tlsrpt+gzip) and an
uncompressed application/tlsrpt+json report are read; the JSON fields of §4.4 are read one
by one, and the report Hermod's `TlsRptReportService` writes reads back; JSON nested 100000
deep, broken gzip, broken base64 and truncated JSON are no report - DATA is still answered
with 250 and the session goes on; 20000 failure-details are read in time. A DSN from `MAIL
FROM:<>` is taken and stored as it arrived; with NOTIFY=SUCCESS,FAILURE it gets no DSN back
(RFC 3461 §6); relayed, it keeps the null reverse-path (RFC 5321 §4.5.5); 3000 recipient
groups are taken in time. The DSN Hermod writes follows RFC 6522 §3 and RFC 3464 §2.2 and
§2.3 to the strict reader, field by field: the order of the parts, Reporting-MTA, typed
values, the Status grammar, dates, Original-Recipient only with ORCPT. `StatusOf` takes
5.1.1 from `550 5.1.1`, and refuses a code of another class, class 6 and a four-digit
detail.

### I-1
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`a3270801`).
**A gzip bomb was inflated whole, in memory and onto disk, before the reply to DATA**
(`Reporting/TlsRptIngestor.cs:203` to `:210`, `Gunzip`: `gz.CopyTo(output)` into a
`MemoryStream` with no limit, then `:155`, `Encoding.UTF8.GetString(bytes)`, and `:341`,
`File.WriteAllText(..., json)`): 175 KiB of mail whose application/tlsrpt+gzip part inflates
to 128 MiB of valid JSON make the server allocate 1430 MiB and keep the 128 MiB on disk
under `tls-reports-received`. RFC 8460 §6.5, application/tlsrpt+gzip: "Security
considerations related to gzip compression are discussed in RFC 6713"; RFC 6713 §4:
"Applications should treat any data with due skepticism"; RFC 8460 §7: "An attacker could
inject malicious code into the report, exploiting any vulnerabilities in the report-handling
systems of the receiving domain". Anyone can send such a report, without signing in: it
needs a local recipient and a `TLS-Report-Domain` header (`:47`) - the recipient does not
have to be the rua mailbox. The work is done inside the session, before the 250
(`SMTPSession.cs:1432`, reply at `:1507`). At the default `MaxMessageSize` of 25 MB one
message inflates until the `MemoryStream` gives up at 2 GiB, every parallel session costs
that again, and a JSON string under 1 GiB is written to disk once per message.
`DmarcReportReader` has the limit this code lacks (`ReadAtMost`, 20 MiB). Test:
`A_gzip_bomb_is_not_unpacked_whole`.

Fixed: a report is unpacked in blocks and given up once it would pass a limit, the new
`SMTPServerConfig.MaxTlsRptReportSize` (default 10 MiB); anything larger is no report -
nothing parsed, kept or written. Ingestion is still not limited to the rua mailbox, as
Hermod has no setting that names it.

### I-2
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`376946a8`).
**Deeply nested XML overflowed the stack and ended the process**
(`Reporting/DmarcReportReader.cs:284`, `Text`: `Child(Parent, Name)?.Value`): the
`XmlReader` at `:212` sets no limit on depth, so `XDocument.Load` builds a tree of any
depth, and `XElement.Value` collects the text of an element through `XContainer.AppendText`,
which calls itself once per level. 50000 elements nested inside `<domain>` - 350 KiB of XML,
well within the 20 MiB the reader allows, a few KiB gzipped - overflow a thread with a 1.5
MiB stack ("Repeated 24283 times: at System.Xml.Linq.XContainer.AppendText"). A stack
overflow cannot be caught: the whole process ends. RFC 7489 §7.2.1.1: aggregate reports come
by mail from receivers - input from strangers; the reader's own remarks say "a report is
something a stranger sends". `<count>` and every other value are read the same way. Hermod's
server does not call the reader, but any application reading its rua mailbox with it dies on
one report. Test: `Deep_nesting_is_read_or_refused` ("Nesting 50000 deep does not end the
process", in a child process; the 1000-deep case passes).

Fixed: `Parse` reads the document once first and returns null for anything nested deeper
than `DmarcReportReader.MaxDepth` = 32; only then is the tree built.

### I-3
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`22aa8de3`).
**A quoted-printable report part was not decoded, so the report was lost**
(`Reporting/TlsRptIngestor.cs:191` to `:200`, `DecodeBody`: only base64 is decoded -
"quoted-printable(best-effort as-is): treat as raw text bytes"): soft line breaks and `=3D`
stay in the JSON, which does not parse. RFC 2049 §2: "A mail user agent that is
MIME-conformant MUST: ... Recognize the Content-Transfer-Encoding header field and decode
all received data encoded by either quoted-printable or base64 implementations". An
uncompressed application/tlsrpt+json report (RFC 8460 §5.3) is usually one JSON line longer
than the 998 octets RFC 5322 §2.1.1 allows, so the sender has to encode it, and
quoted-printable is one of the two ways. Test: `A_quoted_printable_report_is_read`.

Fixed: `DecodeBody` decodes quoted-printable.

### I-4
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`f853d998`).
**XML in UTF-16, or in UTF-8 with a byte order mark, was no report**
(`Reporting/DmarcReportReader.cs:165`, `Encoding.UTF8.GetString(xml)`, then `:212`, an
`XmlReader` over a `StringReader`): the octets are decoded as UTF-8 whatever they are. With
a UTF-8 BOM the string starts with U+FEFF and the XmlReader refuses the declaration after
it; UTF-16 becomes text that holds no `<feedback`. `Parse` returns null and the report is
gone. XML 1.0 §4.3.3: "All XML processors MUST be able to read entities in both the UTF-8
and UTF-16 encodings", and "Entities encoded in UTF-16 MUST and entities encoded in UTF-8
MAY begin with the Byte Order Mark"; RFC 7489 §7.2.1.1: "The aggregate data MUST be an XML
file". Handing the octets to `XmlReader` as a stream would let it detect the encoding - and
honour an `encoding="ISO-8859-1"` declaration, which today turns "Müller" into "M�ller" (no
finding: XML does not require that encoding). Tests:
`A_report_in_either_encoding_XML_requires_is_read`, three cases (UTF-8 with BOM, the same
gzipped, UTF-16).

Fixed: the encoding is found from the octets - byte order mark or declaration, UTF-8 if
neither - and a leading byte order mark in decoded text is dropped.

### I-5
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`febac950`).
**A date_range outside years 1 to 9999 threw `ArgumentOutOfRangeException`**
(`Reporting/DmarcReportReader.cs:287` to `:290`, `Seconds`:
`DateTimeOffset.FromUnixTimeSeconds(seconds)` for any Int64, while only `XmlException` is
caught, at `:265`): `<begin>99999999999999</begin>` does not make `Parse` return null, as
its documentation says ("or null when it holds none") - the call throws. RFC 7489 Appendix
C: `<xs:element name="begin" type="xs:integer"/>`, and `end` alike - any integer is valid in
the schema. A reader that throws on a value a stranger writes loses that report and whatever
its caller was doing, the loop over a mailbox for one. Tests:
`A_date_range_out_of_range_does_not_throw`, two cases.

Fixed: such a date is none, and the rest of the report is read.

### I-6
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`ea4f3004`).
**A next hop's status code with leading zeros went into the DSN as it was**
(`DsnGenerator.cs:338`, `^(?:\d{3}[ -])?([245]\.\d{1,3}\.\d{1,3})(?:\s|$)`, and `:307`,
`return match.Groups[1].Value`): `\d{1,3}` matches `01` and `007`, so `StatusOf(550, "550
5.01.1 ...")` returns `5.01.1`, which `BounceHandler.cs:278` writes into the `Status:` field
of the bounce. RFC 3463 §2: "Each numeric sub-code within the status-code MUST be expressed
without leading zero digits"; RFC 3464 §2.3.4 takes its Status from there. A reply with
`5.01.1` has no RFC 3463 status code, so the DSN should carry the reply class (`5.0.0`), as
it already does for `5.1.1000`. Tests:
`A_status_code_with_leading_zeros_does_not_go_into_a_DSN`, three cases.

Fixed: a sub-code with a leading zero falls back to the reply class, 5.0.0 or 4.0.0.

### I-7
**Closed** in [Vanaheimr/Hermod#271](https://github.com/Vanaheimr/Hermod/pull/271) (`0b96e51c`).
**The preamble of the multipart was read as a report part**
(`Reporting/TlsRptIngestor.cs:169` to `:186`, `SplitMultipart`: `body.Split(delimiter)`, and
every segment but the closing one is a candidate, the preamble included; the delimiter is
found anywhere, not only at the start of a line): a preamble with a header block naming
application/tlsrpt+json is read as the report, and the report part after it is not read at
all. RFC 2046 §5.1.1: `multipart-body := [preamble CRLF] dash-boundary ...`, `preamble :=
discard-text`, and "implementations must ignore anything that appears before the first
boundary delimiter line or after the last one"; "The boundary delimiter MUST occur at the
beginning of a line". Little harm - the sender of the preamble wrote the report too - but
what is logged and kept is not the report that was sent. Test:
`The_preamble_is_not_read_as_a_report`.

Fixed: the multipart is split line by line at delimiter lines; the preamble is skipped,
and reading stops at the close delimiter.

### I-8
**Closed** in [Vanaheimr/Hermod#478](https://github.com/Vanaheimr/Hermod/pull/478) (`396eb4ae`). **A next hop's status code with a digit of another script went into the DSN as it
was** (`DsnGenerator.cs:387`: `^(?:\d{3}[ -])?([245]\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2}))(?:\s|$)`,
without `RegexOptions.ECMAScript`; `:351` to `:354`: `StatusOf` returns what matched). The fix of
I-6 made the first digit of a sub-code ASCII, but the digits after it are still `\d`: `StatusOf(550,
"550 5.1١.1 ...")` returns `5.1١.1`, and `5.1.1٠`, `5.7.2१` and `4.2２.1` alike. RFC 3463 §2:
`subject = 1*3digit`, `detail = 1*3digit`; RFC 3464 §2.3.4: `status-code = DIGIT "." 1*3DIGIT
"." 1*3DIGIT`, and §2.1: "7bit" encoding "MUST be used" for a message/delivery-status; RFC 5234
Appendix B.1: `DIGIT = %x30-39`. Such a reply has no status code, so the DSN should carry the
class of the reply, as it does for `5.01.1`. Tests:
`A_status_code_in_digits_other_than_ASCII_does_not_go_into_a_DSN`, four cases.

Fixed: the regex matches `[0-9]`; a code with another digit is none, and the DSN carries
X.0.0 of the reply's class.

### I-9
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Nobody asks who signed a TLS report** (`SMTPSession.cs:2097`: what looks like one is ingested). RFC
8460 §3: "Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature by
the reporting domain. Reports lacking such a signature MUST be ignored by the recipient. DKIM signatures MUST
NOT use the "l=" attribute to limit the body length used in the signature."

Anybody who can send a mail to the address of the TLSRPT record writes the statistics of the domain, in the name
of whoever they like. Test: `A_report_without_a_valid_signature_of_the_reporting_domain_is_ignored` - no
signature, one of another domain, one that is broken, one without a key, one with l=. Guards:
`A_report_with_a_valid_signature_of_the_reporting_domain_is_read` - also with a key for `s=tlsrpt`, which signs
no other mail and which the verification of mail therefore refuses, and with a signature of the organizational
domain.

Fixed: the server asks `DNSVerifier.IsSignedTlsReportAsync` before it takes a report in, and logs a warning when
it passes one over. Who calls `TlsRptIngestor.Ingest` directly has to ask that before.

### I-10
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`mx-host` is read from an array only** (`Reporting/TlsRptIngestor.cs:400`). No requirement: RFC 8460
§4.4 says that it is "provided as a JSON array of strings", but the template of the same section has `"mx-host":
mx-host-pattern`, and the example of Appendix B `"mx-host": "*.mail.company-y.example"`. Who wrote a report
after the example is read without its pattern. Test: `The_mx_host_of_the_example_in_Appendix_B_is_read`, one of
two cases. Guard: the array.

Fixed: a string is read as well as an array.

### I-11
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The ingestor reads the MIME of a report in its own way** (`Reporting/TlsRptIngestor.cs:181`, the
transfer encoding with everything behind it, and `:328`, the boundary by a regular expression). RFC 2045 §1: the
MIME header fields "can include RFC 822 comments, which have no semantic content and should be ignored during
MIME processing"; RFC 2231 §3 has a parameter in numbered sections. `MimeMessage` reads both. Test:
`A_report_is_read_whatever_form_its_MIME_header_fields_have`, two of three cases. Guard: a comment behind the
boundary.

Fixed: both fields are read as `MimeMessage` reads them.

### I-12
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`GetInt64` throws for a number in another form than digits** (`Reporting/TlsRptIngestor.cs:373`),
**and the JSON parser at a byte order mark** (`:363`). RFC 8460 §4.4 has a count "an integer, encoded as a JSON
number", and RFC 7159 §6 a number with a fraction and an exponent; §8.1: "implementations that parse JSON texts
MAY ignore the presence of a byte order mark rather than treating it as an error" - a MAY. Test:
`A_TLS_report_is_read_whatever_form_its_JSON_has`, three of four cases. Guard: white space.

Fixed: a number with a fraction or an exponent is read where it is an integer; one that is none counts nothing,
and the rest of the report is read. A byte order mark is passed over.

### I-13
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`Sum` throws** (`Reporting/TlsRptReceivedReport.cs:41`, `Reporting/DmarcReportReader.cs:96`), and
the ingestor asks for the total when everything is done. No requirement; anybody can send such a report, and
nothing but this report is lost. Tests: `Huge_counts_of_a_TLS_report_have_a_total`,
`Huge_counts_of_a_DMARC_report_have_a_total`. Guard: `Counts_are_added`.

Fixed: the total is counted in 128 bits, and ends at the largest Int64 (`Reporting/ReportedCounts.cs`).

### I-14
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The part is read as UTF-8 text and turned back into octets** (`Reporting/TlsRptIngestor.cs:297`),
which leaves no gzip. RFC 2045 §6.2 has binary data go as Content-Transfer-Encoding: binary where the transport
takes it, and the server offers BINARYMIME. Test: `A_gzipped_report_in_binary_is_read`. Guard:
`A_report_in_8bit_is_read`.

Fixed: the octets are taken as they are.

## Message disposition notifications

RFC 8098 as Hermod's server answers a read receipt request on its own (`EnableAutoMdn`,
`MailStorage/MdnGeneratingMailStorage.cs`; `DispositionNotificationTests`, over the wire: a
message with Disposition-Notification-To delivered to a local mailbox, the MDN read from the
relay queue with the suite's `ReportMail`), and as an application meets it in the API for
mail user agents - `DispositionNotification.RequestedBy`, `GoesElsewhere`, `Build` and
`EMail.CreateReadReceipt` (`DispositionNotificationApiTests`). Hermod parses no MDN it
receives, so there is nothing to test there. Covered without a finding: a request to the
reverse-path's own address is answered, also with a display name or the domain in capitals;
no request, no MDN; two local recipients give two MDNs, one each; the MDN is a
multipart/report with report-type=disposition-notification, a text part first and
message/disposition-notification second; it goes to the requester in envelope and To: and
comes From: the recipient; it asks for no MDN itself and has a Message-ID of its own;
Final-Recipient keeps the recipient's capitals; Original-Message-ID is there exactly when
the message had a Message-ID; the Disposition field follows the grammar,
automatic-action/MDN-sent-automatically; processed (not displayed); Reporting-UA follows the
grammar and the report is US-ASCII; a request without a mailbox is delivered and not
answered; 5000 addresses and 20000 nested comments in the request are parsed in time;
`Build` writes a receipt after §3 with manual-action/MDN-sent-manually; `GoesElsewhere` says
so for a third party and not for the domain in capitals. Line numbers refer to `72c2366d`,
under `libs/Hermod/Hermod/SMTP/`.

### K-1
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`16812647`).
**Read receipts were sent automatically to any address a message named**
(`MailStorage/MdnGeneratingMailStorage.cs:91`, `await GenerateReadReceiptsAsync(message,
envelopeTo, ct);` - the reverse-path is not passed on - and `:110` to `:123`, which answer
every `IsReadReceiptRequested` with `sender.SendAsync(mdn, ...)`). Whatever
Disposition-Notification-To says, an MDN goes there: to a third party
(`victim@elsewhere.example` for MAIL FROM:<sender@client.example>), for a message from the
null reverse-path, to `Sender@client.example` for `sender@client.example`, and to every
address of a list - 5000 of them, if the header names 5000. RFC 8098 §2.1: "MDNs MUST NOT be
sent automatically if the address in the Disposition-Notification-To header field differs
from the address in the Return-Path header field ... If obtaining consent is not possible
(e.g., ... the client is not an interactive email client), then an MDN MUST NOT be sent", the
local-part compared "case sensitive", and "Confirmation from the user MUST be obtained (or no
MDN sent) if ... there is more than one distinct address in the Disposition-Notification-To
header field". §6.4: "It is possible for an attacking agent to send a potentially large set
of messages to otherwise unsuspecting third party recipients with a false
Disposition-Notification-To address" - one message to a server with `EnableAutoMdn` is a
mail bomb with as many targets as the header holds, each MDN confirming that the local
address is read. Tests:
`No_MDN_is_sent_automatically_to_an_address_the_reverse_path_does_not_vouch_for`, four cases.

Fixed: the storage gets the reverse-path and sends a receipt automatically only when
there is exactly one requester and it is the reverse-path; for a null or unknown one,
none.

### K-2
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`d1a3203a`).
**A field folded onto many lines kept the session busy for a time that grew with the square
of their number** (`MailStorage/MdnGeneratingMailStorage.cs:108`,
`EMail.Parse(message.RawMessage.Split(...))`, through `EMail/EMail.cs:193`,
`AggregateIndentedLines()`, which is Styx's
`CurrentLine = CurrentLine + Enumerator.Current.TrimStart();` -
`libs/Styx/Styx/Illias/ExtensionMethods/StringExtensions.cs:1305`): every continuation line
copies the whole field so far. 30000 lines take 0.5 s, 60000 1.6 s, 120000 7.6 s, 240000
34 s; under the default 25 MB limit a message can have 6 million. The parse runs on every
stored message when `EnableAutoMdn` is on, whether or not it asks for a receipt, after the
message is stored and before the end of data is answered: the session hangs with a core
busy, the client gives up and sends the message again - stored twice. Without
`EnableAutoMdn` the same message is answered in 0.6 s. RFC 5322 §2.2.3 lets a field be
folded onto any number of lines; a parser that loops on input any sender controls is a
remote denial of service. Test: `A_field_folded_onto_240000_lines_does_not_hold_up_delivery`
(against `72c2366d` its session keeps counting for half a minute after the test ends).

Fixed: `EMail.Parse` unfolds each field with a `StringBuilder` (Styx's
`AggregateIndentedLines` is no longer used there), and the storage parses nothing
without a Disposition-Notification-To at the start of a header line.

### K-3
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`16812647`).
**The MDN was sent from the recipient's address, not from the null reverse-path**
(`MailStorage/MdnGeneratingMailStorage.cs:123`, `sender.SendAsync(mdn, ...)`, the
`SendAsync(EMail)` overload of `MailSender.cs:219`, whose `EMailEnvelop(EMail)` takes the
reverse-path from From: - `EMail/EMailEnvelop.cs:112`,
`this.MailFrom = EMailAddressList.Create(EMail.From);`): the MDN about a message to
alice@hermod.test is queued with MAIL FROM:<alice@hermod.test>. RFC 8098 §3: "The envelope
sender address (i.e., SMTP "MAIL FROM") of the MDN MUST be null (<>), specifying that no
Delivery Status Notification messages nor other messages indicating successful or
unsuccessful delivery are to be sent in response to an MDN." An MDN to an address that does
not exist - with K-1, any address a sender writes into the header - bounces into the local
user's mailbox, and auto-responders answer it. Hermod's own `MdnStorageTests` asserts the
recipient as reverse-path. Test: `The_MDN_is_sent_from_the_null_reverse_path`.

Fixed: the MDN is queued with MAIL FROM:<>.

### K-4
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`76d88464`).
**An MDN was answered with an MDN** (`MailStorage/MdnGeneratingMailStorage.cs:110`,
`if (!mail.IsReadReceiptRequested) return;` - nothing else is looked at): a
multipart/report; report-type=disposition-notification that carries
Disposition-Notification-To is answered with an MDN of its own. RFC 8098 §2.1: "An MDN MUST
NOT itself have a Disposition-Notification-To header field. An MDN MUST NOT be generated in
response to an MDN." The first sentence binds the sender, the second the receiver - Hermod's
own MDNs ask for none, but a peer's MDN that does (by mistake or on purpose) starts a loop
between two servers that answer automatically. Test: `No_MDN_is_sent_in_answer_to_an_MDN`.

Fixed: `CreateReadReceipt` returns null for a multipart/report with
report-type=disposition-notification.

### K-5
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`615b309f`).
**No Original-Recipient field, from the message's header or from ORCPT**
(`EMail/EMail.cs:561`, `$"Final-Recipient: rfc822; {reporter}"`, followed by
Original-Message-ID and Disposition only; `EMail/Mime/DispositionNotification.cs:119`
alike): a message with `Original-Recipient: rfc822;alias@hermod.test`, or delivered with
`RCPT TO:<alice@hermod.test> ORCPT=rfc822;alias@hermod.test`, gets an MDN without the
field. RFC 8098 §3.2.3: "If there is an Original-Recipient header field in the message, or
if information about the original recipient is reliably available some other way, then the
Original-Recipient field MUST be included"; §5 names the ORCPT of RFC 3461 as that way. The
sender correlates MDNs with the address it wrote (§2.3: "to permit automatic correlation of
MDNs with the original message on a per-recipient basis"); after an alias it cannot. Tests:
`Original_Recipient_is_taken_from_the_message`, `Original_Recipient_is_taken_from_ORCPT`,
`A_confirmed_receipt_returns_the_Original_Recipient`.

Fixed: `CreateReadReceipt` and `Build` write Original-Recipient before Final-Recipient,
from a new optional parameter or from the message's header, which the server now writes
from ORCPT ([K-9](#k-9)).

### K-6
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`9ff2c72f`).
**`Build` addressed the receipt to the first of several requesters only**
(`EMail/Mime/DispositionNotification.cs:57`, `RequestedBy` is
`MailboxAddress.ParseList(...).FirstOrDefault(...)`, and `:108`, `builder.To.Add(to);`):
`Disposition-Notification-To: bernd@example.net, Carla <carla@example.org>` gives a receipt
to bernd@example.net alone. RFC 8098 §3: "The MDN MUST be addressed (in both the message
header field and the transport envelope) to the address(es) from the
Disposition-Notification-To header field". `Build` is the receipt a reader confirmed - the
confirmation §2.1 asks for when there are several addresses - and the others never get it.
Test: `A_confirmed_receipt_goes_to_every_address_that_asked`.

Fixed: the receipt is addressed to every distinct requester.

### K-7
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`9ff2c72f`).
**`GoesElsewhere` compared the local-part without case and saw nothing to confirm without a
Return-Path, with a null one, or with several requesters**
(`EMail/Mime/DispositionNotification.cs:72` and `:73`,
`from.Address.Equals(To.Address, StringComparison.OrdinalIgnoreCase)` and
`EnvelopeFrom is { Length: > 0 } envelopeFrom && !envelopeFrom.Equals(To.Address,
StringComparison.OrdinalIgnoreCase)`): `Bernd@example.net` for a message from
`bernd@example.net`, a reverse-path of null (unknown) or "" (<>), and a second requester
next to the sender all give false - "nothing to ask". RFC 8098 §2.1: "the comparison is case
sensitive for the local-part", and "Confirmation from the user MUST be obtained (or no MDN
sent) if there is no Return-Path header field in the message or if there is more than one
distinct address in the Disposition-Notification-To header field". The method is the API's
answer to whether the reader has to be asked; an application that trusts it sends receipts
without consent where the RFC requires it. Tests:
`A_request_the_RFC_wants_confirmed_goes_elsewhere`, four cases.

Fixed: the local-part is compared with case, and each of those cases asks first.

### K-8
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`4be61b67`).
**`CreateReadReceipt` defaulted to automatic-action/MDN-sent-automatically**
(`EMail/EMail.cs:529`, `var disposition = Disposition ??
MessageDisposition.DisplayedAutomatically;`): the method a mail client calls "when the user
displays (or otherwise disposes of) the message", given no disposition, writes
`Disposition: automatic-action/MDN-sent-automatically; displayed`. RFC 8098 §3.2.6.1:
"manual-action ... Unless prescribed otherwise in a particular mail environment, in order to
preserve the user's privacy, this MUST be the default for MUAs", and the same for
"MDN-sent-manually". §6.2: the disposition mode "can leak information about recipient's MUA
configuration". Test: `CreateReadReceipt_defaults_to_manual_action_and_MDN_sent_manually`.

Fixed: the default is manual-action/MDN-sent-manually.

### K-9
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`615b309f`).
**The delivering server wrote no Original-Recipient header field from ORCPT**
(`SMTPSession.cs:1413`, `storage.StoreAsync(stampedMessage, ...)` - the stamped message gets
Authentication-Results and Received, nothing from the recipients' ORCPT): `RCPT
TO:<alice@hermod.test> ORCPT=rfc822;alias@hermod.test` is accepted and the stored message
has no Original-Recipient. RFC 8098 §2.3: "if the ORCPT information is available, the
delivering MTA SHOULD insert an Original-Recipient header field at the beginning of the
message (along with the Return-Path header field)" - the only way the mail client learns the
address it is to return in its MDN (K-5). Test:
`The_delivering_server_writes_Original_Recipient_from_ORCPT`.

Fixed: the session groups local recipients by ORCPT and stores one copy per group, with
`Original-Recipient: type;address` on top; recipients without ORCPT are stored together
as before (`2b12e7da` keeps `FileMailStorage` from overwriting copies written in the
same millisecond). When storing a later group fails, the client gets 451 although an
earlier group is stored, and its retry stores that group again. An ORCPT of the
recipient's own address - Postfix and Hermod's own client send one with every RCPT -
counts as none since
[Vanaheimr/Hermod#274](https://github.com/Vanaheimr/Hermod/pull/274) (`e28f36b5`):
before, it split every message from Postfix into one copy per recipient, which the
interop test `Postfix_delivers_one_message_to_two_recipients` caught.

### K-10
**Closed** in [Vanaheimr/Hermod#272](https://github.com/Vanaheimr/Hermod/pull/272) (`5e37c756`).
**The returned header lost all but the first of repeated fields and the white space of
folded ones** (`EMail/EMail.cs:577`, `lines.AddRange(ToText().TakeWhile(...))`, from
the fields `EMail.Parse` kept: `:119`, `headers.TryAdd(kvp.Key, kvp.Value);` into a
dictionary, and `:193`, `AggregateIndentedLines()`, which drops the white space with the
line break): the text/rfc822-headers part of the MDN has Hermod's Received field but not the
one the message came with, and `Comments: x first<CRLF> second` comes back as
`x firstsecond` - Hermod's own Authentication-Results as `mx.hermod.test;spf=none`, its
Received as `[127.0.0.1])by mx.hermod.test ... id 51F6A1011A61for <alice@hermod.test>;Fri`.
RFC 6522 §4: "The text/rfc822-headers body part SHOULD contain all the mail header fields
from the message that caused the report" - "useful ... for diagnostics based on the Received
header fields"; RFC 5322 §2.2.3: "Unfolding is accomplished by simply removing any CRLF that
is immediately followed by WSP" - the WSP stays. The MDN's own Subject is built the same way.
Tests: `The_returned_header_has_every_Received_field`,
`A_folded_field_is_returned_with_its_white_space`.

Fixed: `EMail.Parse` keeps the raw header lines, and `CreateReadReceipt` returns them.

### K-11
**Closed** in [Vanaheimr/Hermod#332](https://github.com/Vanaheimr/Hermod/pull/332) (`b5141d6c`). **A recipient named twice was sent two MDNs** (`SMTPSession.cs:1005`: a RCPT adds
its recipient as it comes, a second time too; `MailStorage/MdnGeneratingMailStorage.cs:181`:
one MDN for each recipient of the envelope). RFC 8098 §2.1: "A user agent MUST NOT issue more
than one MDN on behalf of each particular recipient. That is, once an MDN has been issued on
behalf of a recipient, no further MDNs may be issued on behalf of that recipient by the same
user agent". A message to `<alice@hermod.test>` in two RCPT commands - RFC 5321 forbids it
nowhere -, asking for a receipt to its own reverse-path, is answered with two MDNs for alice.
Test: `A_recipient_named_twice_gives_one_MDN`; `Two_local_recipients_give_two_MDNs_one_for_each`
stays the guard.

Fixed: `MdnGeneratingMailStorage` skips a recipient it has already reported for, compared as
RFC 8098 §2.1 compares addresses - the local-part case-sensitive and without its quotes, the
domain case-insensitive.

### K-12
**Closed** in [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) (`af1012b0`). **The subject of the message went into the header of the read receipt as it was
decoded** (`EMail/EMail.cs:140`: the Subject, its encoded words decoded; `:639`:
`$"Subject: Read receipt: {Subject}"`, a line of the receipt as it is; `:715`, `ToText`, the
fields as they are; `MailStorage/MdnGeneratingMailStorage.cs:195` and `:206`: the receipt the
server sends on its own, `EnableAutoMdn`, is this one). RFC 2047 §5: "An 'encoded-word' may
replace a 'text' token (as defined by RFC 822) in any Subject or Comments header field" - and
the text of an encoded word is whatever the sender encoded, a CR LF too. RFC 5322 §2.2: "A field
body MUST NOT include CR and LF except when used in "folding" and "unfolding"". A subject
`=?utf-8?B?...?=` of `Termin` CR LF `X-Injected: yes` made the MDN the server queued begin
`Subject: Read receipt: Termin` and go on with a field `X-Injected: yes` of its own; with
`Disposition-Notification-To: sender@client.example` the MDN asked for an MDN, where RFC 8098
§2.1 has "An MDN MUST NOT itself have a Disposition-Notification-To header field"; a bare LF
left a bare LF in the header and the field all the same. The receipt goes to the reverse-path
that asked for it (K-1), so the sender writes into a message the server composes, From: the
local recipient - one that a server which signs what it sends (`SMTPOutboundClient.cs:131` to
`:134`, the signer of the From domain) signs as its own. `CreateReadReceipt`, which a mail
user agent calls, took a `Bcc: spy@collect.example` from the subject the same way - a field
by which the program that sends the receipt sends it to a third party, past the consent of
§2.1. `DispositionNotification.Build` (`EMail/Mime/DispositionNotification.cs:223`) writes
the subject through the builder, in encoded words, and is not affected. Tests:
`The_subject_makes_no_header_field_of_its_own_in_the_MDN` - CR LF and a field, CR LF and a
request for an MDN, a bare LF and a field; `CreateReadReceipt_takes_no_header_field_from_the_subject`
- CR LF and a Bcc, a bare LF and a field; guards: `The_MDN_names_the_subject_of_the_message`,
`CreateReadReceipt_names_the_subject_of_the_message`.

Fixed: the subject goes through `MimeEncoding.UnstructuredHeader`, as the builders write theirs:
a line break or NUL in its text is a space, and the receipt has no field the sender wrote.

### K-13
**Closed** in [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) (`af1012b0`). **A subject in encoded words went into the header of the read receipt as 8-bit
text** (`EMail/EMail.cs:140` and `:639`, as in K-12). RFC 5322 §2.2: "A field body may be
composed of printable US-ASCII characters as well as the space (SP, ASCII value 32) and
horizontal tab (HTAB, ASCII value 9) characters"; RFC 2047 §1: "This memo specifies a protocol
for the representation of non-ASCII text in message headers". A message whose header is
US-ASCII, its subject `=?utf-8?Q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=` (or the same in B), was
answered with `Subject: Read receipt: Grüße aus Köln` in UTF-8 - the MDN the server queued, and
the one `CreateReadReceipt` writes. A next hop without SMTPUTF8 has no way to take it as it
is. Tests: `The_MDN_header_is_US_ASCII_for_a_subject_in_encoded_words` - Q, B;
`CreateReadReceipt_writes_a_header_in_US_ASCII_for_a_subject_in_encoded_words`.

Fixed: text of the subject that is not ASCII is written in encoded words again; an ASCII
subject is written as it is.

### K-14
**Closed** in [Vanaheimr/Hermod#462](https://github.com/Vanaheimr/Hermod/pull/462) (`af1012b0`). **The read receipt was dated with the obsolete zone "GMT"** (`EMail/EMail.cs:640`:
`$"Date: {Timestamp.Now:R}"`, the RFC 1123 pattern of .NET - `Wed, 09 Dec 2026 16:48:48 GMT`).
RFC 5322 §3.3: `zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone`; §4.3 has "GMT" among the
obs-zone; §4: "Though these syntactic forms MUST NOT be generated according to the grammar in
section 3, they MUST be accepted and parsed by a conformant receiver". The DSNs of
`DsnGenerator` write `+0000`. Tests: `The_MDN_is_dated_with_a_numeric_zone`,
`CreateReadReceipt_dates_the_receipt_with_a_numeric_zone`.

Fixed: the receipt is dated with `MimeEncoding.Date`, a numeric zone.

### K-15
**Closed** in [Vanaheimr/Hermod#465](https://github.com/Vanaheimr/Hermod/pull/465) (`bbb000ca`). **A Disposition-Notification-To folded onto short lines became one To: line of the
read receipt** (`EMail/EMail.cs:647`: `$"To: {notifyTo}"`, the field as `EMail.Parse` kept it,
unfolded - see E-32; `MailStorage/MdnGeneratingMailStorage.cs:206`: the receipt the server
sends on its own is this one). RFC 8098 §3: "The MDN MUST be addressed (in both the message
header field and the transport envelope) to the address(es) from the Disposition-Notification-To
header field from the original message for which the MDN is being generated"; RFC 5322 §2.1.1:
"Each line of characters MUST be no more than 998 characters". A request whose display name is
folded onto 30 lines of 50 characters, its address the reverse-path's, was answered by the
server with an MDN whose To: line has 1499 characters; `CreateReadReceipt` wrote one of 1495.
The relay sends it on as it is - to a next hop that RFC 5321 §4.5.3.1.6 lets refuse a line of
more than 1000 octets. Tests: `A_folded_request_makes_no_line_of_more_than_998_characters_in_the_MDN`,
`CreateReadReceipt_writes_no_line_of_more_than_998_characters_for_a_folded_request`.

Fixed: the To: of the receipt is written on the lines the request was folded onto; a CR, LF or
NUL left inside a line is a space.

### K-16
**Closed** in [Vanaheimr/Hermod#470](https://github.com/Vanaheimr/Hermod/pull/470) (`b191bcae`). **Under the Turkish or the Azerbaijani culture a request in capitals had no read
receipt, and a receipt named no Message-ID written in lower case** (`EMail/EMail.cs:582`:
`GetEMailHeader("Disposition-Notification-To")`; `:699`: `GetEMailHeader("Message-ID")` - the
comparison of E-34; `MailStorage/MdnGeneratingMailStorage.cs:195`: the receipt the server sends
on its own is this one). RFC 8098 §2.1: "A request for the receiving user agent to issue message
disposition notifications is made by placing a Disposition-Notification-To header field into the
message"; §3.2.5: the Original-Message-ID field "MUST be present if and only if the original
message contained a Message-ID header field"; RFC 5234 §2.3, as in E-34. Under tr-TR and
az-Latn-AZ "DISPOSITION-NOTIFICATION-TO: alice@example.com" was no request -
`IsReadReceiptRequested` false, `CreateReadReceipt` null - and the receipt for a message with
"message-id: <orig-3@example.com>" had no Original-Message-ID. Tests:
`A_request_written_in_capitals_is_answered_under_every_culture`,
`The_receipt_names_the_Message_ID_written_in_lower_case_under_every_culture` - tr-TR,
az-Latn-AZ each; guard: `A_receipt_reads_its_fields_in_any_case_under_other_cultures` - de-DE,
en-US, invariant.

Fixed with E-34: `GetEMailHeader` compares the names `OrdinalIgnoreCase`.

### K-17
**Closed** in [Vanaheimr/Hermod#496](https://github.com/Vanaheimr/Hermod/pull/496) (`ea492af4`). **A recipient whose local-part in quotes holds an "@" got no MDN, and every recipient
after it none either** (`MailStorage/MdnGeneratingMailStorage.cs:194`: each recipient goes
through `SimpleEMailAddress.Parse`, whose pattern, `EMail/Helpers/SimpleEMailAddress.cs:65`,
`^<?([^@]+)@([^@\>]+)>?$`, takes no second "@", and `:139` throws for it; `MdnGeneratingMailStorage.cs:95`
catches it for the whole loop, so the recipients not yet reached get no MDN; and
`EMail/EMail.cs:639`, the domain of the receipt's Message-ID and Reporting-UA, is what follows
the *first* "@" of the reporter). RFC 8098 §3: "Multiple MDNs may be generated as a result of
one message submission, one per recipient". RFC 5321 §4.1.2: `Local-part = Dot-string /
Quoted-string`, `qtextSMTP = %d32-33 / %d35-91 / %d93-126` - `"a@b"@hermod.test` is a mailbox,
which the server takes and delivers to. With `EnableAutoMdn` and a message to
`"a@b"@hermod.test` and `bob@hermod.test` that asks for a read receipt, in this order, no MDN
was queued at all - "Automatic MDN generation failed: Invalid text representation of an e-mail
address" - and in the other order Bob's alone. A receipt for such a reporter would have had the
Message-ID `<mdn.…@b"@hermod.test>`, no msg-id (RFC 5322 §3.6.4: `msg-id = [CFWS] "<" id-left
"@" id-right ">" [CFWS]`). Tests: `Each_recipient_gets_its_MDN_a_quoted_local_part_with_an_at_too`
(DispositionNotificationTests) - three cases, each MDN also checked for a Message-ID of the
grammar; guards: the same test - a requester `"x@y"@client.example`, a recipient and a
requester in quotes without an "@".

Fixed: `SimpleEMailAddress.TryParse` ends a local-part in quotes at the "@" after its closing
quote, as `SmtpPath.LocalPartOf` and `SmtpPath.DomainOf` read it; `MdnGeneratingMailStorage`
skips a recipient that is no address - with a line in the log - and goes on with the next; and
`CreateReadReceipt` takes the domain of the Message-ID and the Reporting-UA from the parsed
address: the MDN of `"a@b"@hermod.test` has a Message-ID `<mdn.…@hermod.test>`.

### K-18
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A Message-ID that is no msg-id leaves the sender without the read receipt**
(`EMail/Mime/DispositionNotification.cs:234` names it in References, and the builder throws, as in E-51). RFC
8098 §3.2.5: the Original-Message-ID field "MUST be present if and only if the original message contained a
Message-ID header field". The reader agreed to the receipt, and gets an exception. `EMail.CreateReadReceipt`
makes one, with the id as it was written. Test: `A_read_receipt_is_made_whatever_the_Message_ID_is`, three
cases. Guards: an ordinary id, and none.

Fixed: References leaves such an id out, and Original-Message-ID has it as it was written, where it is US-ASCII.

### K-19
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A read receipt that asks for a read receipt is offered one**
(`EMail/Mime/DispositionNotification.cs:60` looks at Disposition-Notification-To, and at nothing else). RFC 8098
§2.1: "An MDN MUST NOT itself have a Disposition-Notification-To header field. An MDN MUST NOT be generated in
response to an MDN." `EMail.CreateReadReceipt` makes none (K-10). Test:
`A_read_receipt_asks_for_no_read_receipt`, one case. Guards: a DSN and an ordinary message.

Fixed: `RequestedBy` is null for a read receipt, and `Build` throws for one.

### K-20
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**A required parameter of the request is passed over** (`EMail/Mime/DispositionNotification.cs:60` and
`EMail/EMail.cs:628`: nobody reads Disposition-Notification-Options). RFC 8098 §2.2: "An importance of
"required" indicates that interpretation of the disposition-notification-parameter is necessary for proper
generation of an MDN in response to this request." For "optional" it goes on that a program that does not
understand the parameter "MAY generate an MDN in response anyway"; for "required" there is no such MAY. That is
how the requirement reads, not a MUST NOT of its own. Hermod understands no parameter, and
`MdnGeneratingMailStorage` sends such receipts on its own. Test:
`A_request_with_a_required_parameter_nobody_understands_is_not_answered`, two cases. Guards: an optional
parameter, and "required" as a value of one.

Fixed: a request with a required parameter is not answered, by either of the two.

### K-21
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The From of a read receipt has the name of the reader as it is** (`EMail/EMail.cs:671`, the text of
the `EMailAddress`). RFC 5322 §3.4: name-addr = [display-name] angle-addr, display-name = phrase - and a phrase
with a comma is a quoted-string (§3.2.4), one that is not US-ASCII encoded words (RFC 2047 §5 (3)). `From: Doe,
John <john@example.org>` is a From of two, the first of them no mailbox; "John (Sales)" is John with a comment;
"Jörg Müller" makes the receipt an internationalized message, which goes to no server without SMTPUTF8.

The server's automatic receipts have no name in From, and are not affected. Test:
`The_From_of_a_read_receipt_names_its_reader`, three cases. Guards: "John Doe", and a name with angle brackets,
which is read right as it is.

Fixed: the name is written as a phrase, in quotes or in encoded words where it needs them.

### K-22
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The parts of a read receipt say they are 7bit when they are not** (`EMail/EMail.cs:685`, `:709`,
`:728`: no part has a Content-Transfer-Encoding, and neither has the multipart). RFC 2045 §6.1:
""Content-Transfer-Encoding: 7BIT" is assumed if the Content-Transfer-Encoding header field is not present",
§6.2: "Labelling unencoded data containing 8bit characters as "7bit" is not allowed". The header of the message
comes back as it was, in UTF-8 where it was, and the address of an internationalized reader is in all three
parts. The server's automatic receipts are made this way, too. Test:
`The_parts_of_a_read_receipt_are_what_they_say`, two cases. Guard: a receipt in US-ASCII.

Fixed: each part, and the multipart, says 8bit where it is.

### K-23
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**An internationalized read receipt is none** (`EMail/EMail.cs:709`, `:728`). RFC 6533 §5: "The second
part of the multipart/report uses a new media type, message/global-disposition-notification", systems that write
it "SHOULD use the UTF-8 address type for all addresses containing characters outside the ASCII repertoire", and
the third part is message/global-headers, "same as for DSNs". message/disposition-notification is US-ASCII (RFC
8098 §3.1), and so is an address of the type rfc822. Hermod's DSNs have it right. Tests:
`A_reader_with_an_internationalized_address_is_named_with_the_address_type_utf_8`,
`The_header_of_an_internationalized_message_is_returned_as_message_global_headers`, one case each. Guards: both
in US-ASCII.

Fixed: what is not US-ASCII is reported as message/global-disposition-notification, with the address type utf-8,
and as message/global-headers.

### K-24
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**`Reporting-UA` is written as it is given** (`EMail/EMail.cs:695`,
`EMail/Mime/DispositionNotification.cs:239`). RFC 8098 §3.2.1: `ua-product = *([FWS] text)`, and text is
US-ASCII without CR and LF (RFC 5322 §3.5). "Mailer", CRLF, "X-Evil: two" is two fields; "Bürofix 1" is not
US-ASCII. Test: `The_Reporting_UA_of_a_read_receipt_is_one_field_in_US_ASCII`, four of six cases, for
`EMail.CreateReadReceipt` and for `DispositionNotification.Build`. Guards: an ordinary name.

Fixed: a control character is written as a space, and what is not US-ASCII as a question mark: the field has no
encoding for it.

### K-25
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`OriginalRecipientField` decodes xtext alone** (`SMTPSession.cs:2237`). A SHOULD - RFC 6533 §5: "a
delivery agent writing a UTF-8 header message in native format SHOULD convert the utf-8-addr-xtext or the
utf-8-addr-unitext form of a UTF-8 address type in the ORCPT parameter to the corresponding utf-8-address form".
Test: `The_Original_Recipient_is_the_address_of_the_ORCPT`, two of its five cases.

Fixed: in a message with SMTPUTF8 the address is written in UTF-8, and in any other in its 7-bit form.

### K-26
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**`DispositionNotification.Build` takes it only when it is ASCII**
(`EMail/Mime/DispositionNotification.cs:303`). RFC 8098 §3.2.3: "If there is an Original-Recipient header field
in the message", then "the Original-Recipient field MUST be included" in the receipt; RFC 6533 §3 has the form
for it: "utf-8-addr-xtext MUST be used instead". Other servers write the field in UTF-8 today, and this one will
with K-25 fixed. Test: `A_confirmed_receipt_returns_the_Original_Recipient_in_7_bit`, two of its four cases.

Fixed: an address of the type utf-8 is written with the escapes of RFC 6533, whichever form the field has.

### K-27
**Closed** in [Vanaheimr/Hermod#602](https://github.com/Vanaheimr/Hermod/pull/602) (`2b380fc9`).
**The automatic MDN is queued without the option** (`MailStorage/MdnGeneratingMailStorage.cs`), with
the header of the message in it. RFC 8689 §6: "Mediators that reoriginate messages should apply REQUIRETLS
requirements in incoming messages [...] to the reoriginated messages to the extent feasible" - a should. Test:
`The_receipt_for_a_message_is_protected_as_the_message_was`; its other case is the guard.

Fixed: the option stays with the message that is delivered, and its receipt has it.

## PGP/MIME and the Public Suffix List

RFC 3156 (MIME Security with OpenPGP) on the framework of RFC 1847, as the e-mail builders
sign (`EMailSecurity.sign`, multipart/signed, §5) and encrypt (`EMailSecurity.encrypt`, the
combined method of §6.2 in multipart/encrypted, §4), as `PgpMime` wraps a signature or a
ciphertext made elsewhere, and as `EMail.VerifyPgpSignature`, `DecryptPgp` and
`DecryptAndVerifyPgp` take a message from someone else - with RFC 9580 where RFC 3156 hands
over to OpenPGP (`PgpMimeTests`). The suite reads the MIME with a reader of its own and makes,
checks and opens signatures and ciphertexts with BouncyCastle directly, not through Hermod's
`OpenPGP` class. And the Public Suffix List algorithm (publicsuffix.org, "Formal algorithm")
over Hermod's embedded copy of the list, with the list's own test vectors, and RFC 7489 §3.2
as `DNSVerifier` uses it for DMARC (`PublicSuffixTests`). Line numbers refer to `72c2366d`.

Covered without a finding: multipart/signed with `protocol="application/pgp-signature"`
quoted, exactly two parts, the second `application/pgp-signature`; `micalg` for SHA-1,
RIPEMD-160 and SHA-224 to SHA-512 is `pgp-` and the RFC 9580 text name and is the hash the
signature was made with; the signature holds over the first part as sent, headers included,
for ASCII, non-ASCII, trailing white space, a "From " line, a 120-character line and a
multipart/mixed with an attachment - the text is quoted-printable where it has to be, 7 bit,
no trailing white space, no line over 998; multipart/encrypted with
`protocol="application/pgp-encrypted"` quoted, a `Version: 1` part and an
`application/octet-stream` part; the ciphertext opens to a MIME entity in CRLF, signed by the
sender, in a SEIPD packet whose MDC holds, and its plaintext is canonical as §6.2 requires;
`PgpMime.Signed` writes the signed part octet for octet (with or without a final line break),
takes `micalg` from the signature and refuses 8 bit and bare LF; `PgpMime.Encrypted` as §4
has it. On receipt: binary and canonical-text signatures made elsewhere verify, so does a
part signed with its final CRLF; a changed body, a changed content header or one added space
does not; a signature by another key, an unsigned mail and an S/MIME multipart/signed are not
valid (and the last does not throw); an encrypted message signed by the sender is found
valid, one unsigned or signed by someone else is not; a signed-then-encrypted message (§6.1)
decrypts to a multipart/signed that verifies. The Public Suffix List: the list is embedded
(`DNSVerifications/public_suffix_list.dat`, VERSION 2026-07-15, both divisions), and all 78
test vectors of `tests/test_psl.txt` pass - case, leading dot, unlisted TLDs, wildcards
(`*.mm`, `*.kobe.jp`), exceptions (`!www.ck`, `!city.kobe.jp`), IDN and punycode (Hermod
answers in A-labels); `!pref.hokkaido.jp`, `!city.kawasaki.jp` and the PRIVATE division apply
(two tenants of github.io are two organizations); case and a trailing dot do not change the
Organizational Domain. DMARC: news.example.co.uk is relaxed-aligned with a signature of
example.co.uk and finds the record at `_dmarc.example.co.uk`; two
registrants under co.uk, under test.ck or under github.io do not align; `adkim=s` does not use
the Organizational Domain; the Organizational Domain under `*.ck` is found three labels deep;
an author domain in U-labels aligns with its A-label signature and record (RFC 8616 §6).

### G-1
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`fd87ea38`).
**A ciphertext was decrypted whether or not its integrity held**
(`../BouncyCastle/OpenPGP.cs:440` to `:516`, `DecryptAndVerify`, which `EMail.DecryptPgp`
and `EMail.DecryptAndVerifyPgp` call): `var clearFactory = new
PgpObjectFactory(encrypted.GetDataStream(privateKey));` reads the literal data and `return
(plaintext, signature);` hands it out - `encrypted.Verify()`, the MDC check, is never
called, and `IsIntegrityProtected()` never asked. A SEIPD packet whose ciphertext was
changed in transit decrypts to the changed plaintext: one flipped bit turns "account 4711 as
agreed" into "account 4711!as agre" followed by a block of garbage, and `DecryptPgp` returns
it. A message in the obsolete SED packet, which has no MDC at all, decrypts without a word.
RFC 9580 §5.13.1: "A mismatch of the hash indicates that the message has been modified and
MUST be treated as a security problem"; §5.7 on the SED packet: "An implementation SHOULD
reject such a packet and stop processing the message. If an implementation chooses to
process the packet anyway, it MUST return a clear warning that a non-integrity-protected
packet has been processed" - `PgpDecryptionResult` has no place for one; §13.7: "it SHOULD
NOT attempt to parse nor release decrypted data to the user". This is the malleability EFAIL
exploits in PGP/MIME: a CFB gadget changes the plaintext of a captured message, and a mail
client that renders what Hermod released sends it to the attacker. `DecryptAndVerifyPgp`
reports a changed signed message as `Invalid` - but releases its plaintext all the same, and
an unsigned one is not protected by anything. Tests:
`A_ciphertext_changed_in_transit_is_refused`,
`A_ciphertext_without_integrity_protection_is_refused`.

Fixed: a packet without integrity protection (SED) is refused before anything is
decrypted, and an MDC that does not hold throws `PgpException`; no plaintext is
released.

### G-2
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`56d719bf`).
**A multipart/signed with a third part verified as valid** (`EMail/EMail.cs:320`
to `:325`): `var parts = Body.NestedBodyparts.ToList(); if (parts.Count < 2) ...` takes
`parts[0]` and `parts[1]` and never looks at how many there are. RFC 3156 §5: "The
multipart/signed body MUST consist of exactly two parts"; RFC 1847 §2.1: "The
multipart/signed content type contains exactly two body parts." Anyone holding one genuinely
signed message of Alice's can add a part ("P.S.: No, pay the invoice to account 666
instead.") and `VerifyPgpSignature` still says `Valid` - for a message whose body now
carries text no signature covers. Test: `A_multipart_signed_with_a_third_part_is_not_valid`.

Fixed: more than two parts are `Invalid`.

### G-3
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`fde0662d`).
**A part the application attached was signed as it was not sent**
(`EMail/Builder.cs:731` and `:737`): the signed material is
`bodypartToBeSecured.ToText().Select(line => line.TrimEnd())`, and `//ToDo: Apply
Content-Transfer-Encoding`. The trimming applies to what is signed only; the part goes out
as it was. The builder's own text is quoted-printable where it would have trailing white
space or 8 bit, so it is not hurt - but an `EMailBodypart` added with `AddAttachment` is
taken as it is: a 7bit text attachment with "Item 1   " is signed as "Item 1" and sent as
"Item 1   ", and the signature does not verify at the recipient; an 8bit attachment is
signed and sent in 8 bit. RFC 3156 §3: "all data signed according to this protocol MUST be
constrained to 7 bits (8-bit data MUST be encoded using either Quoted-Printable or Base64)"
... "implementations MUST make sure that no trailing whitespace is present after the MIME
encoding has been applied"; §5: "(signed message and transmitted message MUST be
identical)". Tests: `An_attached_text_part_with_trailing_white_space_is_signed_as_sent`,
`An_attached_8bit_text_part_is_signed_in_7bit`.

Fixed: a part that needs it is encoded as quoted-printable or base64 before signing,
signed untrimmed and sent as signed; the application's part is not changed.

### G-4
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`56d719bf`).
**A broken signature part threw instead of failing verification**
(`EMail/EMail.cs:342` and `:344`, into `../BouncyCastle/OpenPGP.cs:337` to `:340`):
`PgpUtilities.GetDecoderStream(ArmoredSignature)` and `factory.NextPgpObject()` are not
guarded. An armor header around a broken packet throws `IOException: invalid header
encountered`, armor around no base64 throws `ArmoredInputException: invalid armor` - out of
`VerifyPgpSignature`, into the application that checks incoming mail. RFC 3156 §5: "The
second body MUST contain the OpenPGP digital signature" - a part that holds none is a failed
verification, a result the sender of the message controls; plain text without armor already
gives `NoSignature`. Test: `A_signature_part_without_a_signature_is_not_valid` (two of its
three cases).

Fixed: a signature part that does not read is `Invalid`.

### G-5
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`7be69186`).
**`PgpMime.Signed` took a signed part with trailing white space**
(`EMail/Mime/PgpMime.cs:52`, `CheckSignedPart`, `:151` to `:180`): it refuses 8 bit, bare CR
and LF and lines over 998 octets - "anything else some relay on the way would change, and the
signature with it" - but not white space at the end of a line, which relays change as well.
RFC 3156 §3: "implementations MUST make sure that no trailing whitespace is present after the
MIME encoding has been applied", and the note: "The restrictions on whitespace are necessary
in order to make the hash calculated invariant under the text and binary mode signature
mechanisms". Test: `PgpMime_Signed_refuses_a_part_with_trailing_white_space`.

Fixed: a space or tab before CR LF or at the very end is refused.

### G-6
**Closed** in [Vanaheimr/Hermod#273](https://github.com/Vanaheimr/Hermod/pull/273) (`fde0662d`).
**micalg for SHA3 was `pgp-sha3_256`, not `pgp-sha3-256`**
(`EMail/Builder.cs:745`): `MicAlg = "pgp-" + HashAlgorithm.ToString().ToLowerInvariant()`
spells the BouncyCastle enum, `Sha3_256`. RFC 3156 §5: "Hash-symbols are constructed from the
text names registered in [1] or according to the mechanism defined in that document by
converting the text name to lower case and prefixing it with the four characters "pgp-"";
RFC 9580 §9.5 registers "SHA3-256" and "SHA3-512". The signature itself is made with SHA3,
so a reader that takes micalg at its word hashes for an algorithm that does not exist.
(`PgpMime.MicAlg` refuses SHA3 rather than misname it.) Test:
`The_micalg_of_a_SHA3_signature_is_its_registered_text_name` (SHA3-256, SHA3-512).

Fixed: the new `PgpMime.MicAlg(HashAlgorithmTag)` names hashes as RFC 9580 does.

### G-7
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The OpenPGP parts are read as they stand** (`EMail/EMail.cs:431`, `:526`). RFC 2049 §2: a
MIME-conformant mail user agent MUST "Recognize the Content-Transfer-Encoding header field and decode all
received data encoded by either quoted-printable or base64 implementations"; RFC 3156 §3: "it would be wise for
an implementation to accept messages with any content-transfer-encoding". A gateway that encodes every
attachment in base64 makes a signed message one without a signature, and an encrypted one cannot be opened.
Tests: `A_signature_in_a_transfer_encoding_verifies`, `A_ciphertext_in_a_transfer_encoding_is_decrypted`, two
cases each.

Fixed: the parts are decoded before they are read.

### G-8
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**What a key says of itself is not asked** (`../BouncyCastle/OpenPGP.cs:367` and `:483`: the
mathematics alone decide). RFC 9580 §5.2.1.11: "A revoked key is not to be used", §5.2.1.12 the same of a
subkey, and §5.2.3.31: "If a key has been revoked because of a compromise, all signatures created by that key
are suspect. However, if it was merely superseded or retired, old signatures are still valid." §5.2.3.13 and
§5.2.3.18 have the validity period of a key and of a signature; §5.2.3.29 the flag 0x02, "This key may be used
to sign data".

Revoking a stolen key is what its owner can do; here its signatures stay `Valid`, and `PgpSignatureVerification`
says nothing else either. Tests: `A_signature_of_a_key_not_to_be_used_is_not_reported_as_valid`, nine cases, and
`A_signature_of_a_revoked_key_inside_the_encryption_is_not_reported_as_valid`. Guards:
`A_signature_made_while_its_key_was_to_be_used_is_valid` - a key that expired or was superseded since, and a
revocation by somebody else, which counts for nothing.

Fixed: `OpenPGP.KeyStatus` reads what a key says of itself, for the time the signature was made. The status is
`KeyRevoked`, `KeyExpired`, `SignatureExpired` or `Invalid`.

### G-9
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The packets are expected in one order, one of each** (`../BouncyCastle/OpenPGP.cs:361`, `:445`,
`:483`). RFC 9580 §10.4: detached signatures "are simply one or more Signature packets"; §5.8: a marker packet
"MUST be ignored when received"; §5.4: "if a message contains more than one one-pass signature, then the
Signature packets bracket the message; that is, the first Signature packet after the message corresponds to the
last One-Pass Signature packet"; §5.1: "Zero or more PKESK packets and/or SKESK packets (Section 5.3) precede an
encryption container".

The signature of the sender behind somebody else's is `NoMatchingKey`, and before it, inside an encryption,
`Invalid`: the first one-pass signature is checked against the wrong signature. A passphrase among the session
keys is an `InvalidCastException`. Tests: `The_senders_signature_is_found_among_the_packets`,
`The_senders_signature_is_found_among_several_inside_the_encryption`,
`A_message_with_other_packets_is_decrypted`, two cases each. Guards: one signature, and
`Several_signatures_of_others_are_not_the_senders`.

Fixed: every signature is looked at, and one of the sender's that holds is enough. Marker packets are passed
over, and of several session keys the one that fits is taken.

### G-10
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The builder takes the first key whose algorithm can** (`EMail/Builder.cs:687`, to encrypt to; `:694`
and `:773`, to sign with, the first key whatever it is). RFC 9580 §5.2.3.29: the flags 0x04, "This key may be
used to encrypt communications", and 0x02, "This key may be used to sign data", and "the unstated flags are
considered to be zero"; §5.2.1.11, §5.2.1.12 and §5.2.3.13 for the revoked and the expired.

An RSA key with a subkey for encryption gets everything encrypted to its primary key, which may be offline, or
on a card that does not decrypt with it; and after a revocation the mail still goes to the key that was stolen.
Tests: `A_message_is_encrypted_to_the_key_for_encryption_in_use`, three of four cases,
`No_message_is_encrypted_to_a_revoked_key`, `A_message_is_signed_with_the_key_for_signing`, one of two. Guards:
one key for everything, and a primary key that signs.

Fixed: `OpenPGP.EncryptionKeyOf` and `SigningKeyOf` choose the key: the one that is for it, and neither revoked
nor expired. Without one there is no message, and an exception.

### G-11
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The hash of a signature is not looked at** (`../BouncyCastle/OpenPGP.cs:367`, and `:292`, `:605` for
the one that is made). RFC 9580 §9.5: "Implementations MUST NOT generate signatures with MD5, SHA-1, or
RIPEMD-160", and "Implementations MUST NOT validate any recent signature that depends on MD5, SHA-1, or
RIPEMD-160." Tests: `A_recent_signature_with_a_broken_hash_is_not_reported_as_valid`,
`No_signature_is_made_with_a_broken_hash`, three cases each; to refuse is right as well. Guards: SHA-256,
SHA-384 and SHA-512.

Fixed: such a signature is `WeakAlgorithm`, and none is made.

### G-12
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The back signature of a subkey is not asked for** (`../BouncyCastle/OpenPGP.cs:362`). RFC 9580
§5.2.1.8: "A signature that binds a signing subkey MUST have an Embedded Signature subpacket in this binding
signature that contains a 0x19 signature made by the signing subkey on the primary key and subkey." Without it,
whoever takes the signing key of somebody else for a subkey of their own has the signatures of that somebody
verify as theirs. Test: `A_signature_of_a_subkey_needs_the_back_signature_of_that_subkey`, two of three cases.
Guard: a subkey that has it.

Fixed: a signing subkey without a back signature that verifies is none of this key.

### G-13
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The kind and the length of a key are not looked at** (`../BouncyCastle/OpenPGP.cs:252`, `:362`,
`:795`). RFC 9580 §12.4: "An implementation MUST NOT encrypt, sign, or verify using RSA keys of a size less than
2048 bits"; §12.5: "An implementation MUST NOT sign or verify using DSA keys"; §12.6: "An implementation MUST
NOT encrypt using Elgamal keys". Tests: `A_signature_of_a_weak_key_is_not_reported_as_valid`,
`No_message_is_signed_with_a_weak_key`, `No_message_is_encrypted_to_a_weak_key`, two cases each.

Fixed: a signature of such a key is `WeakAlgorithm`, and nothing is signed with one or encrypted to one.

### G-14
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The critical bit is not looked at** (`../BouncyCastle/OpenPGP.cs:367`). A SHOULD - RFC 9580
§5.2.3.7: "If a subpacket is encountered that is marked critical but is unknown to the evaluating
implementation, the evaluator SHOULD consider the signature to be in error"; §5.2.3.24 has the same for a
notation. Tests: `A_critical_subpacket_nobody_knows_makes_a_signature_invalid`,
`A_critical_notation_nobody_knows_makes_a_signature_invalid`, with the bit. Guards: without it.

Fixed: such a signature is `Invalid`.

### G-15
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The preferences of a key are not read** (`../BouncyCastle/OpenPGP.cs:795`, `:659`). RFC 9580 §12.2:
"An implementation MUST NOT use a symmetric algorithm that is not in the recipient's preference list"; §12.3.1
has the same of compression; §9.3: "Implementations MUST NOT encrypt data with IDEA, TripleDES, or CAST5". And a
builder that is not to compress writes a Compressed Data packet of algorithm 0, which §12.3.1.1 forbids. A
recipient whose program has AES-128 only cannot read what is sent to them. Tests:
`A_message_is_encrypted_with_a_cipher_every_recipient_takes`, `No_message_is_encrypted_with_an_old_cipher`,
`A_message_is_compressed_as_the_recipient_takes_it`, `An_uncompressed_message_has_no_Compressed_Data_packet`,
eleven cases. Guards: recipients who take what the builder uses.

Fixed: `OpenPGP.CipherFor` and `CompressionFor` take what all recipients take. IDEA, TripleDES and CAST5 are not
used, and what is not compressed is in no Compressed Data packet.

### G-16
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The plaintext becomes UTF-8 before its header is read** (`EMail/EMail.cs:465`, `:505`). RFC 3156 §3:
"Data that is ONLY to be encrypted is allowed to contain 8-bit characters and trailing whitespace and therefore
need not undergo the conversion to a 7bit format". Each octet that is no UTF-8 is U+FFFD, and cannot be had
back. Test: `An_8bit_text_inside_the_encryption_is_read_in_its_charset`, three of four cases. Guard: UTF-8.

Fixed: each part is read in the charset it names (`MimeMessage.TextOf`).

### G-17
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**Only a key of the named Key ID is tried** (`../BouncyCastle/OpenPGP.cs:447`). A MAY - RFC 9580
§5.1.8: "An implementation MAY accept or use a Key ID of all zeros, or an omitted key fingerprint, to hide the
intended decryption key. In this case, the receiving implementation would try all available private keys,
checking for a valid decrypted session key." GnuPG writes one for a blind copy. Test:
`A_message_to_an_anonymous_recipient_is_decrypted(True)`. Guards: a named recipient, and a message to somebody
else.

Fixed: where the Key ID is zero, each private key is tried.

### G-18
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**BouncyCastle refuses an armor whose checksum is wrong** (`../BouncyCastle/OpenPGP.cs:346`, `:59`,
`:75`, `:107`, which take its decoder as it is). RFC 9580 §6.1: "An implementation MUST NOT reject an OpenPGP
object when the CRC24 footer is present, missing, malformed, or disagrees with the computed CRC24 sum". Tests:
`A_signature_is_verified_whatever_the_checksum_of_its_armor_is`,
`A_key_is_read_whatever_the_checksum_of_its_armor_is`, three of five cases each. Guards: the right checksum and
none, and an encrypted message, of which the footer is not read.

Fixed: the footer is taken out before BouncyCastle reads the armor (`PgpPackets`).

### G-19
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The first packet is the signature, or there is none** (`../BouncyCastle/OpenPGP.cs:349`, `:466`,
`:493`, `:526`). RFC 9580 §4.3: "an unknown non-critical packet MUST be ignored", and §5.14 of a Padding packet:
"Such a packet MUST be ignored when received." An unknown critical packet has the whole sequence rejected - and
is not seen when it is behind the signature. Tests: `A_packet_beside_a_signature_is_passed_over`,
`A_packet_inside_the_encryption_is_passed_over`, eight cases. Guards: padding behind the signature, and
`A_message_with_an_unknown_critical_packet_is_refused`.

Fixed: `PgpPackets` takes out what is to be passed over, and refuses a sequence with an unknown critical packet.

### G-20
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**What BouncyCastle throws at one signature ends the reading of all**
(`../BouncyCastle/OpenPGP.cs:349`, `:526`). RFC 9580 §5.2.5: an implementation "MUST NOT halt processing on the
packet stream or reject other signatures in the same packet stream just because an unknown or invalid signature
exists". Tests: `A_signature_that_is_not_understood_does_not_hide_one_that_holds`,
`A_signature_that_is_not_understood_does_not_hide_an_encrypted_message`, three cases. Guards: a signature of an
unknown version, which is passed over already, and `A_signature_that_is_not_understood_is_not_valid`.

Fixed: a signature that cannot be read is taken out, and when it was the only one the result is `Invalid`. At most
`OpenPGP.MaxCompressionLayers` layers of compression, eight, are opened for one.

### G-21
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**BouncyCastle throws at the packet, and with it the message is gone**
(`../BouncyCastle/OpenPGP.cs:432`). RFC 9580 §10.3.2.1: "An implementation processing an Encrypted Message MUST
discard any preceding ESK packet with a version that does not align with the version of the payload." Test:
`A_session_key_packet_of_another_version_is_discarded`, two of four cases. Guards: a PKESK packet of version 9,
and none.

Fixed: a session key packet whose version does not fit the encrypted data is taken out.

### G-22
**Closed** in [Vanaheimr/Hermod#593](https://github.com/Vanaheimr/Hermod/pull/593) (`27278896`).
**The bundle is read by BouncyCastle as it stands** (`../BouncyCastle/OpenPGP.cs:59`). RFC 9580 §4.3:
"an unknown non-critical packet MUST be ignored", §5.14 the same of padding, and §5.2.5 has an unknown or
invalid signature reject nothing else. Test: `A_key_is_read_whatever_follows_it`, four of five cases. Guard: two
keys without anything between them.

Fixed: a key goes through `PgpPackets`, too.

### G-23
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The type is looked at, and not the protocol** (`EMail/Helpers/EMailBodypart.cs:69`). RFC 3156 §5:
OpenPGP signed messages have "a "protocol" parameter which MUST have a value of "application/pgp-signature"",
and §4 the same for "application/pgp-encrypted". An application warns of a forged message where somebody else's
mail program has signed with S/MIME. Tests: `A_multipart_signed_of_another_protocol_is_not_signed_with_OpenPGP`,
two cases, `A_multipart_encrypted_of_another_protocol_is_not_encrypted_with_OpenPGP`. Guard:
`A_multipart_signed_of_OpenPGP_is_one`, two cases.

Fixed: `EMailBodypart` asks for the protocol as well. Another one is a multipart as any other.

### G-24
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**The type is not looked at** (`libs/Hermod/Hermod/BouncyCastle/OpenPGP.cs:828`). RFC 9580 §5.2.1: a
signature of a document says that the signer "owns it, created it, or certifies that it has not been modified";
a time stamp is "only meaningful for the timestamp contained in it" (§5.2.1.14), and of 0xFF an implementation
"MUST NOT validate any signature made with this type" (§5.2.1.16). A time stamping service, or a program that
signs for its key and for something else, signs messages in the eyes of Hermod. Tests:
`A_signature_of_something_else_does_not_sign_a_message`, six cases,
`A_signature_of_something_else_does_not_sign_an_encrypted_message`, two. Guard:
`A_signature_of_a_document_signs_a_message`, two cases.

Fixed: a signature counts when it is of the type 0x00 or 0x01, a document's. Any other is invalid for a message.

### G-25
**Closed** in [Vanaheimr/Hermod#597](https://github.com/Vanaheimr/Hermod/pull/597) (`6a22bd33`).
**Only the Key ID is written** (`libs/Hermod/Hermod/BouncyCastle/OpenPGP.cs:1170`). A SHOULD - RFC
9580 §5.2.3.35: "This subpacket SHOULD be included in all signatures." Two keys can be made that have the same
Key ID. Test: `A_signature_has_the_fingerprint_of_its_key`. Guards:
`A_signature_has_the_Key_ID_of_its_key_and_its_time`,
`A_signature_that_names_its_key_by_the_fingerprint_alone_is_verified`.

Fixed: each signature has the subpacket with the fingerprint, of a subkey too.

## Observations without a test yet

None left. Of those the first round noted:

- **`VerifySpf` / `VerifyDkim` / `VerifyDmarc` had no effect** - fixed in Hermod
  `0eb11d09` ("The verification switches and session limits are applied"), outside
  this suite's PRs.
- **Unbounded line reads** - fixed with S-1 ([Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95)):
  `SMTPLineReader` enforces the limit while reading, so a peer that never sends CR LF
  cannot grow the buffer past it.
- The others became S-18, S-19, C-8, C-9 and C-10 above, all closed.
