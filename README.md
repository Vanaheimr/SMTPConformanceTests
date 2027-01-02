# SMTP Conformance Tests for Vanaheimr Hermod

[![CI](https://github.com/Vanaheimr/SMTPConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/SMTPConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/SMTPConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/SMTPConformanceTests/actions/workflows/nightly.yml)

Conformance and interoperability tests for the SMTP stack of
[Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) — the inbound
`SMTPServer`/`SMTPSession` (MTA, submission and implicit-TLS ports) and the
`SMTPSubmissionClient` — judged against the RFCs, not against Hermod itself.

Same shape as the sibling suites (DNS, NTS, SSH, HTTP/1…3): Hermod, Styx, and
MetrologicalCBOR.NET and TOTP.NET, which Styx and Hermod find beside themselves,
are git submodules under `libs/`, the tests build against exactly the pinned
revisions, and every check is either an RFC requirement with its section in the
test description, or an interop result against an independent implementation.

**State (2027-01-02, Hermod `80882a4e`):** 3523 tests, **all pass**. What the two hundred and thirty-seventh to the
two hundred and seventy-eighth round found is fixed in [#602](https://github.com/Vanaheimr/Hermod/pull/602).
The two hundred and seventy-eighth round looked for the text of a message in the trace of the client - 2 tests,
1 finding: each line is in it ([C-55](FINDINGS.md#c-55)).
The two hundred and seventy-seventh round counted the octets a message takes on the wire - 2 tests, 1 finding:
each line is a record of TLS ([C-54](FINDINGS.md#c-54)).
The two hundred and seventy-sixth round gave up a large chunk of BDAT - 2 tests, 1 finding: the session keeps
its 32 MB ([L-11](FINDINGS.md#l-11)).
The two hundred and seventy-fifth round sent a message of 700,000 header fields - 2 tests, 1 finding: 4 MB of
them are 221 in memory ([L-10](FINDINGS.md#l-10)).
The two hundred and seventy-fourth round went on with the two hundred and sixty-fourth, and is counted there.
The two hundred and seventy-third round opened a second queue on the same directory - 2 tests, 1 finding: it
delivers what the first is delivering ([O-74](FINDINGS.md#o-74)).
The two hundred and seventy-second round started a server again that was stopped - 2 tests, 1 finding: it
listens, and says nothing ([S-125](FINDINGS.md#s-125)).
The two hundred and seventy-first round sent 21 kinds of messages that are made to take time - thousands of
fields, of folded lines, of names in a DKIM signature, of comments, 50 ARC sets - of 512 KB and 2 MB: the time
grows with the length, 1.8 seconds at most. No test, no finding.
The two hundred and seventieth round counted what a look at the queue reads - 2 tests, 1 finding: every octet of
every message, once a minute ([O-73](FINDINGS.md#o-73)).
The two hundred and sixty-ninth round did so from the other side, in the log of the relay - 3 tests, 1 finding:
a next hop clears the screen ([O-72](FINDINGS.md#o-72)).
The two hundred and sixty-eighth round looked for credentials in the same log - 1 test, 1 finding: the exchange
of SCRAM is in it ([S-124](FINDINGS.md#s-124)).
The two hundred and sixty-seventh round wrote into the log of the server from outside - 9 tests, 1 finding: a
client without an account makes lines of its own ([S-123](FINDINGS.md#s-123)).
The two hundred and sixty-sixth round put emojis where they have to be encoded - 7 tests, 1 finding: they become
two replacement characters ([E-100](FINDINGS.md#e-100)).
The two hundred and sixty-fifth round named the relay by another name in the MX records - 3 tests, 1 finding: it
delivers to itself ([O-71](FINDINGS.md#o-71)).
The two hundred and sixty-fourth round opened a queue of 150 large messages, and filled one - 4 tests, 1
finding, the same both times: all of them are in memory ([O-70](FINDINGS.md#o-70)).
The two hundred and sixty-third round sent a gzipped TLS report in binary - 2 tests, 1 finding: it is not read
([I-14](FINDINGS.md#i-14)).
The two hundred and sixty-second round put messages into messages - 2 tests, 1 finding: each level is a copy
([L-9](FINDINGS.md#l-9)).
The two hundred and sixty-first round gave messages a Message-ID that is none - 4 tests, 1 finding: it is
written ([E-99](FINDINGS.md#e-99)).
The two hundred and sixtieth round gave header fields names that are none - 8 tests, 1 finding: they are
written, a line break and all ([E-98](FINDINGS.md#e-98)).
The two hundred and fifty-ninth round asked for a receipt for a message with REQUIRETLS - 2 tests, 1 finding: it
goes without the option ([K-27](FINDINGS.md#k-27)).
The two hundred and fifty-eighth round sent mail to 1,000 names below one domain with MTA-STS - 2 tests, 1
finding: the policies take 145 MB, for a year ([L-8](FINDINGS.md#l-8)).
The two hundred and fifty-seventh round let the queue fail when a TLS report is due - 1 test, 1 finding: it is
lost ([T-29](FINDINGS.md#t-29)).
The two hundred and fifty-sixth round listed 500 addresses for TLS reports - 2 tests, 1 finding: each gets a
mail ([T-28](FINDINGS.md#t-28)).
The two hundred and fifty-fifth round let the DNS and the queue fail when a DMARC report is due - 5 tests, 1
finding: it is lost ([R-37](FINDINGS.md#r-37)).
The two hundred and fifty-fourth round asked again which accounts there are - 4 tests, 1 finding: the iteration
count and the time tell ([S-122](FINDINGS.md#s-122)).
The two hundred and fifty-third round gave the smart host RSA key transport alone - 2 tests, 1 finding, on
Windows alone: the relay signs in ([P-10](FINDINGS.md#p-10)).
The two hundred and fifty-second round gave a domain 60 MX hosts - 2 tests, 1 finding: all are tried, one after
the other ([O-69](FINDINGS.md#o-69)).
The two hundred and fifty-first round had a message wait for the one before it - 2 tests, 1 finding: when its
time is over, it failed for no reason ([C-53](FINDINGS.md#c-53)).
The two hundred and fiftieth round greeted the submission client with a refusal - 3 tests, 1 finding: it reports
a wrong login ([C-52](FINDINGS.md#c-52)).
The two hundred and forty-ninth round turned on the trace of the submission client - 3 tests, 1 finding: the
password is in it ([C-51](FINDINGS.md#c-51)).
The two hundred and forty-eighth round sent a message twice through the mailer that only keeps it - 2 tests, 1
finding: the second is an exception ([C-50](FINDINGS.md#c-50)).
The two hundred and forty-seventh round counted what the statistics of the queue count - 2 tests, 1 finding, and
came to other numbers ([O-68](FINDINGS.md#o-68)).
The two hundred and forty-sixth round asked for a report on a message with REQUIRETLS that is stored here - 2
tests, 1 finding: it goes without the option ([D-31](FINDINGS.md#d-31)).
The two hundred and forty-fifth round asked who hears of the delay then - 2 tests, 1 finding: one sender of them
all ([D-30](FINDINGS.md#d-30)).
The two hundred and forty-fourth round let 50 messages wait for a destination that is away - 2 tests, 1 finding:
no other is tried again ([O-67](FINDINGS.md#o-67)).
The two hundred and forty-third round did the same under an enforced MTA-STS policy - 4 tests, 1 finding: the
policy is set aside ([M-14](FINDINGS.md#m-14)).
The two hundred and forty-second round gave the smart host TLSA records that cannot be used - 4 tests, 1
finding: the password goes to any certificate ([P-9](FINDINGS.md#p-9)).
The two hundred and forty-first round looked at who may read the files of the server - 3 tests, 1 finding, on
Linux alone: everybody ([L-7](FINDINGS.md#l-7)).
The two hundred and fortieth round submitted with REQUIRETLS to an application - 2 tests, 1 finding: it is not
told of it ([S-121](FINDINGS.md#s-121)).
The two hundred and thirty-ninth round closed a listening socket the server was handed - 2 tests, 1 finding: the
server goes round in a circle, 24,000 lines of log a second ([S-120](FINDINGS.md#s-120)).
The two hundred and thirty-eighth round had a client send commands and read no reply - 3 tests, 1 finding: it is
waited for without end ([S-119](FINDINGS.md#s-119)).
The two hundred and thirty-seventh round had the application fail where the server asks it - 6 tests, 1 finding:
the session ends without a reply ([S-118](FINDINGS.md#s-118)).
What the hundred and ninety-fifth to the two hundred
and thirty-sixth round found is fixed in [#600](https://github.com/Vanaheimr/Hermod/pull/600).
The two hundred and thirty-sixth round put somebody else in the place of the smart host and of the submission
server, with a certificate nobody vouches for - 6 tests, no finding: neither client gives its password away.
The two hundred and thirty-fifth round had the submission client look for a server with an IPv6 address alone - 3
tests, 1 finding: it asks for the A record and gives up ([C-49](FINDINGS.md#c-49)).
The two hundred and thirty-fourth round had the submission client meet a server of TLS 1.2 - 2 tests, 1 finding:
it speaks TLS 1.3 alone, and cannot be told otherwise ([C-48](FINDINGS.md#c-48)).
The two hundred and thirty-third round sent 7200 commands in no order at all, one by one and at once, and held
every reply against a model of the order of commands - 2 tests, no finding.
The two hundred and thirty-second round relayed 120 messages of 12 sessions at once, also to a next hop that
refuses 30 percent of the recipients for now - 2 tests, no finding: each arrived once, and whole.
The two hundred and thirty-first round submitted with Perl's `Net::SMTP`, which `git send-email` uses - 1 test, no
finding.
The two hundred and thirtieth round compared every enhanced status code the stack sends with the IANA registry,
and read how the names in a certificate are matched - no test, no finding.
The two hundred and twenty-ninth round offered the submission port with implicit TLS one cipher suite of TLS 1.2
at a time - 7 tests, 1 finding, on Windows alone: RSA key transport, and CBC without encrypt-then-MAC
([T-27](FINDINGS.md#t-27)).
The two hundred and twenty-eighth round had the smart host refuse the credentials of the relay - 6 tests, 1
finding: every message in the queue goes back to its sender ([O-66](FINDINGS.md#o-66)).
The two hundred and twenty-seventh round had one host come back with the next address of its /64 - 8 tests, 1
finding: every limit per client counts from zero ([L-6](FINDINGS.md#l-6)).
The two hundred and twenty-sixth round ran the whole suite on Debian without ICU, as .NET runs in small container
images, and in the time zone of the Chatham Islands - 4 tests, 1 finding: without ICU nothing normalizes a
password, and other domains are taken for U-labels ([S-117](FINDINGS.md#s-117)).
The two hundred and twenty-fifth round asked with SCRAM twice for a name that has no account - 2 tests, 1 finding:
the salt is another one each time, and an account's is not ([S-116](FINDINGS.md#s-116)).
The two hundred and twenty-fourth round measured which lines of the stack the suite runs - 86.5 percent, without
the interop tests - and read the others - 3 tests, 1 finding: a TLSA record at an alias in a signed zone is
passed over when the host it leads to is in no signed zone ([N-15](FINDINGS.md#n-15)).
The two hundred and twenty-third round sent with nullmailer, over STARTTLS with the mechanism it chooses and with
LOGIN, over implicit TLS, and with a wrong password - no test, no finding.
The two hundred and twenty-second round canonicalized 60,000 header fields and bodies made at random, read 13,000
MIME trees with the older `EMail` class, and gave 27 parsers 238,000 long fields of little sense, to see whether
one takes more than its share of time - no test, no finding.
The two hundred and twenty-first round took the DNS away at the moment a TLS report is due - 3 tests, 1 finding:
the report is never sent, and what was counted is gone ([T-26](FINDINGS.md#t-26)).
The two hundred and twentieth round held the addresses the relay does not connect to against the IANA registries
of special-purpose addresses - 3 tests, 1 finding: three IPv6 prefixes that are not global are missing
([P-8](FINDINGS.md#p-8)).
The two hundred and nineteenth round compared the stack's tables with CPython's, code point by code point: what a
U-label may hold, what SASLprep makes of a name, which character sets it knows; and read 20,000 dates, 20,000
address lists and 20,000 MIME trees made at random - 3 tests, 1 finding: 59 combining marks of musical notation
and for symbols pass as part of a domain ([S-115](FINDINGS.md#s-115)).
The two hundred and eighteenth round had CPython's `email` package read 1500 messages of each of Hermod's two
builders, made at random, and Hermod 5000 of CPython's, in 14 character sets and in UTF-7, which it does not
decode, and looked at the name the submission client puts into the TLS handshake - 6 tests, no finding. 400 of the messages are a test now.
The two hundred and seventeenth round went through every combination of replies to a message for three recipients,
and through 1200 sessions of commands in any order - 11 tests, 1 finding: when MAIL, DATA or the message is
refused, the submission client does not say with what code ([C-47](FINDINGS.md#c-47)). The relay does what each
reply asks for, and the server answers each order of commands as RFC 5321 has it.
The two hundred and sixteenth round looked at how much of the queue is in memory - 2 tests, 1 finding: every
message that is due, and all of it ([O-65](FINDINGS.md#o-65)).
The two hundred and fifteenth round measured how the time of 388 functions that read text grows with its length,
and gave them 1.5 million short texts at random - 4 tests, 1 finding: the subject of a reply takes the square of
it ([E-97](FINDINGS.md#e-97)). None of them threw an exception it should not.
The two hundred and fourteenth round gave SCRAM extensions that nobody knows - 3 tests, 1 finding: one that comes
twice ends the attempt with an exception ([C-46](FINDINGS.md#c-46)).
The two hundred and thirteenth round signed in with a user name whose accent is a character of its own - 8 tests,
2 findings: with PLAIN and LOGIN it goes as it was typed, from the client ([C-45](FINDINGS.md#c-45)) and to the
smart host ([O-64](FINDINGS.md#o-64)).
The two hundred and twelfth round read a boundary that looks like an encoded word - 4 tests, 1 finding: it is
decoded, and the message has no parts then ([E-96](FINDINGS.md#e-96)). In this and the six rounds before, some
60 files of the stack were read line by line that had been tested from outside alone.
The two hundred and eleventh round measured the lines of an ARC set - 5 tests, 1 finding: with many signatures or
results they are longer than a line may be ([A-25](FINDINGS.md#a-25)).
The two hundred and tenth round mixed left-to-right and right-to-left letters in a label - 8 tests, 1 finding:
such a domain is accepted ([S-114](FINDINGS.md#s-114)).
The two hundred and ninth round sent a message to blind copies alone - 3 tests, 2 findings: it arrives without any
destination field, through the client ([C-43](FINDINGS.md#c-43)) and through the queue
([O-62](FINDINGS.md#o-62)).
The two hundred and eighth round answered the relay with codes that are none - 5 tests, 1 finding: it tries again
for days ([O-61](FINDINGS.md#o-61)).
The two hundred and seventh round had a server refuse a mechanism it offers, or the whole attempt for now - 23
tests with the two before, 3 findings: neither the client ([C-44](FINDINGS.md#c-44)) nor the relay
([O-63](FINDINGS.md#o-63)) goes on to another mechanism, and the client takes a broken server for a wrong
password ([C-42](FINDINGS.md#c-42)). CRAM-MD5 answers as the example of RFC 2195 does. The two before found
nothing: curl, msmtp, s-nail and NeoMutt as clients of the server and aiosmtpd as the server of both clients, 13
tests; and what the relay does when the best MX host cannot take 8BITMIME, SMTPUTF8 or BINARYMIME.
The two hundred and fourth round compared the status codes of messages refused for their authentication with RFC
7372 - 2 tests, 1 finding: where several checks fail, the first is named alone ([S-113](FINDINGS.md#s-113)).
The two hundred and third round read TLS reports a gateway had touched, and kept them under other calendars - 6
tests, 2 findings: a character that is none of base64 loses a report ([T-24](FINDINGS.md#t-24)), and the file of
a report has the year 2570 in its name on a Thai server ([T-25](FINDINGS.md#t-25)).
The two hundred and second round had a name server take its time over every lookup of an SPF record - 2 tests, 1
finding: the evaluation has no limit of its own ([V-63](FINDINGS.md#v-63)).
The two hundred and first round published DKIM keys in the form RFC 6376 names - 5 tests, 2 findings: neither DKIM
([V-62](FINDINGS.md#v-62)) nor ARC ([A-24](FINDINGS.md#a-24)) reads them.
The two hundredth round wrote TLS-Required with white space before its colon - 3 tests, 1 finding: the field is
not seen then ([O-60](FINDINGS.md#o-60)).
The hundred and ninety-ninth round asked what a relayed message says of its size - 2 tests, 1 finding: nothing
([O-59](FINDINGS.md#o-59)).
The hundred and ninety-eighth round sent a message to 30,000 recipients in one group of commands - 2 tests, 1
finding: client and server wait for each other ([C-40](FINDINGS.md#c-40)).
The hundred and ninety-seventh round signed in with SCRAM - 7 tests, 2 findings: the client sends the user name as
it was typed ([C-39](FINDINGS.md#c-39)), and computes as many iterations as a server asks for
([C-41](FINDINGS.md#c-41)).
The hundred and ninety-sixth round put white space behind the commands - 16 tests, 1 finding: some of them are
refused for it ([S-112](FINDINGS.md#s-112)).
The hundred and ninety-fifth round looked beneath TLS at how a connection ends - 7 tests, 3 findings: the server
([S-111](FINDINGS.md#s-111)), the submission client ([C-38](FINDINGS.md#c-38)) and the relay
([O-58](FINDINGS.md#o-58)) close it without the alert that says so.
What the hundred and fifty-third to the hundred
and ninety-fourth round found is fixed in [#597](https://github.com/Vanaheimr/Hermod/pull/597), but for two findings
of the DNS, [V-61](FINDINGS.md#v-61) and [M-13](FINDINGS.md#m-13), which are fixed in
[cfcb2c3c](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c). The hundred and ninety-fourth round had
the connection to the next hop lost after the replies to RCPT - 3 tests, 1 finding: a recipient refused for good
is tried again with the others ([O-57](FINDINGS.md#o-57)). The four rounds before it found nothing: MTA-STS
policies over real HTTPS, 26 answers of their server; what is optional in TLS-RPT; messages without an empty line;
and this suite under five other cultures.
The hundred and eighty-ninth round asked a name server on the wire, and no stub of the DNS client - 13 tests, 2
findings: an alias to a name with an underscore in it is no answer at all. So are the DKIM keys and the DMARC
policy of every domain that has them with its provider ([V-61](FINDINGS.md#v-61)), and a delegated MTA-STS
policy ([M-13](FINDINGS.md#m-13)).
The hundred and eighty-eighth round and the one before started the relay anew while a message waits, and had the
first MX host refuse EHLO - 5 tests, 2 findings: after every start the sender is told of the delay once more
([O-55](FINDINGS.md#o-55)), and a 554 to EHLO bounces the message, though there is a second MX host
([O-56](FINDINGS.md#o-56)).
The hundred and eighty-sixth round and the hundred and eighty-second followed the original recipient into the
header of a message and into its receipt - 9 tests, 2 findings: the header has it in escapes where it may be in
UTF-8 ([K-25](FINDINGS.md#k-25)), and a receipt leaves it out when it is ([K-26](FINDINGS.md#k-26)).
The hundred and eighty-fifth round and the hundred and eighty-third let the relay wait and look up - 7 tests, 2
findings: 50 messages that wait for one domain keep the retries of all others from being sent
([O-53](FINDINGS.md#o-53)), and an MX host with an underscore in its name is said to have no address, without
asking ([O-54](FINDINGS.md#o-54)).
The hundred and eighty-fourth round compared message ids - 6 tests, 1 finding: two that are equal have two hash
codes ([E-95](FINDINGS.md#e-95)).
The hundred and eighty-first round put the trust anchor of DANE-TA into the DNS alone - 12 tests, 1 finding: it is
not used from there ([N-14](FINDINGS.md#n-14)).
The hundred and eightieth round was, with the three before, about signing in - 18 tests, 3 findings: names and
passwords of a user file are compared as they are written ([S-108](FINDINGS.md#s-108)), an account is unknown
while the file is read again ([S-109](FINDINGS.md#s-109)), and the authorization identity is compared unprepared
([S-110](FINDINGS.md#s-110)). Some 40 odd inputs for PLAIN and SCRAM found nothing.
The hundred and seventy-sixth round looked at the address a DMARC report names - 4 tests, 1 finding: a link-local
one has its zone with it ([R-36](FINDINGS.md#r-36)).
The hundred and seventy-fifth round went through the MUST sentences of the core RFCs that no test named - 12
tests, 1 finding: replies have UTF-8 in them where they must not ([S-107](FINDINGS.md#s-107)). The seven rounds
before it found nothing: SASLprep; curl, msmtp, Net::SMTP and gsasl as clients; the DMARC reports against the
schema of RFC 9990, and the samples of parsedmarc; 7953 random messages of the builders, read by Python; some 35
hostile inputs of up to 400 KB for 17 parsers; Exim 4.98 in both directions.
The hundred and sixty-seventh round compared what is taken for a U-label with IDNA2008, in 3.3 million labels, and
read reports on messages with UTF-8 addresses - 19 tests, 2 findings: symbols and punctuation are taken
([S-106](FINDINGS.md#s-106)), and a report on an internationalized message writes the original recipient in
escapes ([D-29](FINDINGS.md#d-29)).
The hundred and sixty-sixth round
read what others keep to test their own programs: the DKIM messages of Mail::DKIM, the ARC test suite, 115
bounces from flufl.bounce, the messages of MIME-tools - 33 tests, 5 findings: a tag-list that is none is taken, in DKIM ([V-59](FINDINGS.md#v-59)) and in ARC
([A-22](FINDINGS.md#a-22)); the i= of a signature is not decoded ([V-60](FINDINGS.md#v-60)), an
ARC-Message-Signature may cover an ARC-Seal ([A-23](FINDINGS.md#a-23)), and a subject in base64 with a bit too
much is not ([E-94](FINDINGS.md#e-94)). 700 ARC chains and 1200 signatures of Hermod, compared with dkimpy and
Mail::DKIM, and 829836 damaged inputs for the parsers found nothing more.
The hundred and sixty-fifth round sent reports with counts as large as a number can be - 3 tests, 1 finding: their
total does not fit, and the whole report has failed ([I-13](FINDINGS.md#i-13)).
The hundred and sixty-fourth round exchanged signed and encrypted messages with GnuPG, 28 tests that found
nothing, and signed messages with signatures of every type - 18 tests, 3 findings: a certification of a key, or
a time stamp, counts as the signature of a message ([G-24](FINDINGS.md#g-24)), a message signed with S/MIME has
an invalid OpenPGP signature ([G-23](FINDINGS.md#g-23)), and Hermod signs without the fingerprint of its key
([G-25](FINDINGS.md#g-25)).
The hundred and sixty-third round read texts in every charset IANA has a name for, beside Python - 10 tests, 1
finding: Windows-31J, CP936 and the ISO-8859-8-E of Hebrew mail are not known, though their octets are
([E-93](FINDINGS.md#e-93)).
The hundred and sixty-second round wrote 3000 messages and had Python read them - 5 tests, 2 findings: a message
attached as a file is in base64, which its type forbids ([E-91](FINDINGS.md#e-91)), and a comma makes a line
with an encoded word 77 characters long ([E-92](FINDINGS.md#e-92)).
The hundred and sixty-first round wrote 314000 dates, addresses, parameters and message ids from the grammar, and
read them - 25 tests, 4 findings: "21Nov97" is no date ([E-87](FINDINGS.md#e-87)), white space behind a route
stays in the address ([E-88](FINDINGS.md#e-88)), a parameter whose first section is missing takes the file name
away ([E-89](FINDINGS.md#e-89)), and a comment between two words of a name joins them
([E-90](FINDINGS.md#e-90)).
The hundred and sixtieth round presented certificates for another purpose under a DANE-TA trust anchor - 4 tests,
1 finding: one for clients, or for signing code, makes a mail server ([N-13](FINDINGS.md#n-13)).
The hundred and fifty-ninth round kept 400 sessions with a next hop that refuses some recipients, and then the
message - 9 tests, 2 findings: what was said to each recipient is forgotten when the message fails
([O-52](FINDINGS.md#o-52)), and a failure can be reported with a status of success ([D-28](FINDINGS.md#d-28)).
The hundred and fifty-eighth round answered EHLO with a parameter behind SMTPUTF8 - 2 tests, 1 finding: the
submission client takes the extension for not offered ([C-37](FINDINGS.md#c-37)).
The hundred and fifty-seventh round asked which header fields the signature of the relay covers when the
configuration names none - 7 tests, 1 finding: not those of the one-click unsubscription, and neither Reply-To
nor Cc ([V-58](FINDINGS.md#v-58)).
The hundred and fifty-sixth round read Authentication-Results - 9 tests, 2 findings: a forged field of this server
stays when it has no semicolon behind the name ([S-105](FINDINGS.md#s-105)), and of several DKIM signatures one
is told of ([V-56](FINDINGS.md#v-56)).
The hundred and fifty-fifth round sent mail whose From names a domain that is no host name, and published policies
with a tag twice - 9 tests, 2 findings: with an underscore in a subdomain the p=reject of the domain above is
passed by ([V-57](FINDINGS.md#v-57)), and of two p= the last one counts ([V-55](FINDINGS.md#v-55)).
The hundred and fifty-fourth round ran the test suite of OpenSPF, 203 cases, against the SPF check - 10 tests, 1
finding: 199 have the result the suite wants, and the other four name a host with a "/" in it
([V-54](FINDINGS.md#v-54)).
The hundred and fifty-third round read 10116 replies of the server, in whole sessions - 16 tests, 4 findings: RSET
stands in for EHLO ([S-104](FINDINGS.md#s-104)), a BDAT chunk has to arrive whole within one timeout
([S-102](FINDINGS.md#s-102)), PLAIN and LOGIN look for the user name as it was typed
([S-103](FINDINGS.md#s-103)), and the Received field of a submission does not name the cipher suite
([S-101](FINDINGS.md#s-101)).
What the hundred and tenth to the hundred and
forty-ninth round found is fixed in [#592](https://github.com/Vanaheimr/Hermod/pull/592), [#593](https://github.com/Vanaheimr/Hermod/pull/593) and, what RFC 9989, 9990 and 9991 ask of
DMARC, [#594](https://github.com/Vanaheimr/Hermod/pull/594); the error report of R-29 went with RFC 7489, and its eight tests. The hundred and
forty-ninth round read Appendix A.6.3 of RFC 5322 - 3 tests, 1 finding: a line of white space in a
folded field ends the header section, and the rest of it is text ([E-86](FINDINGS.md#e-86)). Comparing address
lists, dates, parameters and multiparts that were made at random with what they were made of, SPF with pyspf,
and DKIM and ARC with dkimpy, found nothing more.
The hundred and forty-eighth round measured how the time to read a header field grows with its length - 4 tests, 1
finding: with the square of it, for a Date of opening parentheses ([E-85](FINDINGS.md#e-85)). Nineteen pieces
repeated in 23 header fields, sent to a server, found no other.
The hundred and forty-seventh round nested multiparts in multiparts, and compression in compression - 7 tests, 1
finding: EMail.Parse ends the process at some thousand levels, and on a server with EnableAutoMdn a stranger can
send them ([E-84](FINDINGS.md#e-84)).
The hundred and forty-sixth round built a message with nothing but what a message needs - 4 tests, 1 finding:
without a To, or without a Subject, the builder throws ([E-83](FINDINGS.md#e-83)).
The hundred and forty-fifth round read a TLS report whose JSON is written in another way - 4 tests, 1 finding: a
count as 5326.0, or a byte order mark, and the report is lost ([I-12](FINDINGS.md#i-12)).
The hundred and forty-fourth round attached files without naming their type - 9 tests, 2 findings: a PDF is a text
in UTF-8 ([E-81](FINDINGS.md#e-81)), and what the library has no name for has the media type "unknown", which is
none ([E-82](FINDINGS.md#e-82)).
The hundred and forty-third round read messages with a field that is there twice - 10 tests, 2 findings: EMail has
the recipients of the last To, Cc or Bcc alone, and the others are sent nothing ([E-79](FINDINGS.md#e-79)), and
of two From the last, where everything else takes the first ([E-80](FINDINGS.md#e-80)).
The hundred and forty-second round read a stored message with the eyes of its other recipients - 5 tests, 1
finding: X-Envelope-To names the blind copies to all of them ([S-100](FINDINGS.md#s-100)).
The hundred and forty-first round sent what was received before, and to a recipient without a domain - 19 tests, 2
findings: the Return-Path of the first delivery goes along ([C-35](FINDINGS.md#c-35)), and MailSender leaves out
a recipient without a domain and says nothing ([C-36](FINDINGS.md#c-36)).
The hundred and fortieth round looked at the keys DkimKeyGenerator makes - 7 tests, 2 findings: the key record has
its name in U-labels ([V-52](FINDINGS.md#v-52)), and a new key is saved over the one that is there
([V-53](FINDINGS.md#v-53)).
The hundred and thirty-ninth round asked who may receive a DMARC report, by RFC 9990 and [RFC
9991](https://www.rfc-editor.org/rfc/rfc9991.html) - 7 tests, 2 findings: one customer of a registry can send
its reports to another one that did not ask for them ([R-34](FINDINGS.md#r-34)), and a registry gets the failure
reports of its customers ([R-35](FINDINGS.md#r-35)).
The hundred and thirty-eighth round read [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html), the aggregate
reports of DMARC, and validates them against its schema - 24 tests, 4 findings: every report is the XML of RFC
7489, which a receiver is told to discard ([R-30](FINDINGS.md#r-30)); a policy in test mode has no reason
([R-31](FINDINGS.md#r-31)), what is published is told in part ([R-32](FINDINGS.md#r-32)), and a size behind a
report address, which is obsolete, still keeps the report back ([R-33](FINDINGS.md#r-33)).
The hundred and thirty-seventh round asked what the server does with a message under p=reject, and what it writes
about the policy - 7 tests, 2 findings: it refuses for the policy alone, which RFC 9989 forbids
([V-50](FINDINGS.md#v-50)), and Authentication-Results has no policy.dmarc ([V-51](FINDINGS.md#v-51)).
The hundred and thirty-sixth round read [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), which has
obsoleted RFC 7489 in May 2026 - 45 tests, 5 findings: the policy is looked up by the Public Suffix List, not by
the walk up the DNS that replaces it ([V-45](FINDINGS.md#v-45)), and so is alignment ([V-46](FINDINGS.md#v-46));
np=, the policy of subdomains that do not exist, is not read ([V-47](FINDINGS.md#v-47)), nor t=y, which asks for
a policy one level weaker ([V-48](FINDINGS.md#v-48)); and pct=, which is gone, still lets messages out of the
policy ([V-49](FINDINGS.md#v-49)).
The hundred and thirty-fifth round asked when a TLS report goes out, and under whose name - 12 tests, 3 findings:
one that nobody signs is sent ([T-21](FINDINGS.md#t-21)), it is tried for five days where a day is asked for
([T-22](FINDINGS.md#t-22)), and the submitter is not the domain of its contact-info ([T-23](FINDINGS.md#t-23)).
The hundred and thirty-fourth round asked the same of the session keys of an encrypted message, and of a key - 9
tests, 2 findings: a session key in a packet of another version makes the message unreadable for everybody
([G-21](FINDINGS.md#g-21)), and a packet that is not understood takes a key away, and the keys behind it
([G-22](FINDINGS.md#g-22)).
The hundred and thirty-third round asked what may be wrong beside an OpenPGP object without harm to it - 37 tests,
3 findings: a wrong checksum in the armor makes a signature and a key none ([G-18](FINDINGS.md#g-18)); so does a
packet that is to be passed over ([G-19](FINDINGS.md#g-19)), and a signature that cannot be read hides the one
that can ([G-20](FINDINGS.md#g-20)).
The hundred and thirty-second round asked what is in a mailbox when the storing of a message is broken off - 3
tests, 1 finding: a part of the message, which looks like a whole one ([S-99](FINDINGS.md#s-99)).
The hundred and thirty-first round asked in which forms an operator may write the addresses of a list - 13 tests,
1 finding: an IPv6 address in another form than .NET writes it is never found ([L-5](FINDINGS.md#l-5)).
The hundred and thirtieth round asked the same of the importance of a message and of the parameters of a signed
one - 10 tests, 2 findings: a comment hides the importance ([E-77](FINDINGS.md#e-77)), and a Content-Type that
was read has lost its protocol and its micalg ([E-78](FINDINGS.md#e-78)).
The hundred and twenty-ninth round asked what becomes of the text of an address, and of a list of them - 26 tests,
2 findings: `EMailAddress.Parse` cuts at the first angle bracket, and keeps quotation marks and encoded words as
part of a name ([E-75](FINDINGS.md#e-75)); a list is cut at every comma, also in a name
([E-76](FINDINGS.md#e-76)).
The hundred and twenty-eighth round asked which name of a certificate counts under an MTA-STS policy - 7 tests, 1
finding: one that has the name of the host in its common name alone is valid ([M-12](FINDINGS.md#m-12)).
The hundred and twenty-seventh round asked in which charset a decrypted text is read, and whether a recipient who
is not named can read it - 7 tests, 2 findings: 8-bit text that is no UTF-8 comes out damaged
([G-16](FINDINGS.md#g-16)), and a message to an anonymous recipient is not opened ([G-17](FINDINGS.md#g-17)).
The hundred and twenty-sixth round asked what a comment does to a MIME parameter, and in which byte order UTF-16
is read - 21 tests, 2 findings: a quotation mark or a semicolon in a comment takes the charset, the boundary or
the file name away ([E-73](FINDINGS.md#e-73)), and a text in UTF-16 is read in the wrong order
([E-74](FINDINGS.md#e-74)).
The hundred and twenty-fifth round asked what `EMail` takes for the Message-ID of a message, and when a builder
names a sender - 25 tests, 2 findings: a comment or a space in the field and the message has none, and an answer
to it no thread ([E-71](FINDINGS.md#e-71)); and the author is named again as the sender
([E-72](FINDINGS.md#e-72)).
The hundred and twenty-fourth round asked which algorithms and keys OpenPGP still allows, and what the keys of the
recipients ask for - 36 tests, 5 findings: signatures in MD5, SHA-1 and RIPEMD-160 are made and are valid
([G-11](FINDINGS.md#g-11)), and those of short RSA and of DSA keys ([G-13](FINDINGS.md#g-13)); a subkey is
believed without its back signature ([G-12](FINDINGS.md#g-12)), and a signature with a critical subpacket nobody
knows ([G-14](FINDINGS.md#g-14)); the preferences of the recipients are not asked ([G-15](FINDINGS.md#g-15)).
The hundred and twenty-third round asked which of several TLSA records count, and what becomes of one whose data
is malformed - 17 tests, 2 findings: a certificate that matches only the weaker digest is accepted
([N-11](FINDINGS.md#n-11)), and a digest of a wrong length keeps the mail from being delivered
([N-12](FINDINGS.md#n-12)).
The hundred and twenty-second round asked how an ARC set is read where it differs from a DKIM signature, and what
the sealer signs - 25 tests, 7 findings: an AAR with two DKIM results breaks the chain
([A-15](FINDINGS.md#a-15)), and so does a comment beside the instance ([A-16](FINDINGS.md#a-16)); the names of
tags are read without their case ([A-17](FINDINGS.md#a-17)); the sealer writes U-labels
([A-18](FINDINGS.md#a-18)), takes a key nobody accepts ([A-19](FINDINGS.md#a-19)), signs Authentication-Results
when told to ([A-20](FINDINGS.md#a-20)), and does not sign the DKIM signatures of the message
([A-21](FINDINGS.md#a-21)).
The hundred and twenty-first round asked what an OpenPGP key says of itself, and which packets may stand around a
signature - 37 tests, 4 findings: a signature of a revoked or an expired key is valid ([G-8](FINDINGS.md#g-8)),
and mail is encrypted to such keys, or signed with one that is not for it ([G-10](FINDINGS.md#g-10)); only the
first of several signatures is looked at ([G-9](FINDINGS.md#g-9)); and a signature or a ciphertext in a transfer
encoding is not decoded ([G-7](FINDINGS.md#g-7)).
The hundred and twentieth round asked which TLS reports are to be believed - 14 tests, 3 findings: a report nobody
signed is taken in, although it "MUST be ignored" ([I-9](FINDINGS.md#i-9)); `mx-host` as the example of the RFC
writes it is not read ([I-10](FINDINGS.md#i-10)); nor is a report with a comment behind its transfer encoding,
or a boundary in two sections ([I-11](FINDINGS.md#i-11)).
The hundred and nineteenth round asked what the e-mail builder writes when a field is set by its name, a value is
unusual, or something is attached - 36 tests, 7 findings: "subject" beside "Subject" gives two of them, and
"bcc" is sent ([E-65](FINDINGS.md#e-65)); a message may have no Date ([E-66](FINDINGS.md#e-66)); values are
written as they are, line breaks and all ([E-67](FINDINGS.md#e-67)), in In-Reply-To and References too
([E-68](FINDINGS.md#e-68)); a multipart around 8-bit data says 7bit ([E-69](FINDINGS.md#e-69)); an attached
message is encoded in base64 ([E-70](FINDINGS.md#e-70)); and so a name of a program adds a field to a read
receipt ([K-24](FINDINGS.md#k-24)).
The hundred and eighteenth round asked whether an `EMail` that was read is written back as it was - 14 tests, 3
findings: the parts lose fields, folding and the epilogue, and with them a signature ([E-62](FINDINGS.md#e-62));
one line that is no header field takes the whole body away ([E-63](FINDINGS.md#e-63)); and `Resent-Bcc` is sent
to everybody ([E-64](FINDINGS.md#e-64)).
The hundred and seventeenth round asked what `MimeMessage` gives a mail program to show and to save - 16 tests, 2
findings: the second text of a multipart/mixed, such as the footer of a mailing list, is neither in the body nor
among the attachments ([E-60](FINDINGS.md#e-60)); and the file name of an attachment comes with the directories
it names ([E-61](FINDINGS.md#e-61)).
The hundred and sixteenth round asked what `EMail.Parse` makes of a message that is not as it should be - 16
tests, 5 findings: a From without a mailbox makes the whole message unreadable ([E-55](FINDINGS.md#e-55)); the
last part of a multipart that is not closed is lost ([E-56](FINDINGS.md#e-56)), and what comes after the end of
one is read as parts ([E-57](FINDINGS.md#e-57)); the parts of a digest are text ([E-58](FINDINGS.md#e-58)); and
a Content-Description is written raw, line breaks and all ([E-59](FINDINGS.md#e-59)).
The hundred and fifteenth round asked what a read receipt says when the reader or the message is not US-ASCII - 12
tests, 3 findings: the name of the reader is written raw, a comma and all ([K-21](FINDINGS.md#k-21)); the parts
say they are 7bit and are not ([K-22](FINDINGS.md#k-22)); and an internationalized reader is reported as if the
address were US-ASCII ([K-23](FINDINGS.md#k-23)).
The hundred and fourteenth round asked when a read receipt is made, and when it must not be - 12 tests, 3
findings: none can be made for a message whose Message-ID is no msg-id ([K-18](FINDINGS.md#k-18)), one is
offered for a read receipt ([K-19](FINDINGS.md#k-19)), and a request with a required parameter nobody
understands is answered ([K-20](FINDINGS.md#k-20)).
The hundred and thirteenth round asked what becomes of an unusual message when it is answered, or attached to
another - 17 tests, 4 findings: one whose Message-ID is no msg-id cannot be answered ([E-51](FINDINGS.md#e-51));
a date with a zone of more than 14 hours is none ([E-52](FINDINGS.md#e-52)); a multipart with an 8-bit message
in it says it is 7bit ([E-53](FINDINGS.md#e-53)), and a header in ISO-8859-1 makes a message message/global
([E-54](FINDINGS.md#e-54)).
The hundred and twelfth round asked what a comment does to the address list it stands in - 14 tests, 2 findings: a
quotation mark in a comment, (6'2" tall), swallows the recipient after it ([E-49](FINDINGS.md#e-49)), and the
name in a comment loses its quotation marks and keeps its backslashes ([E-50](FINDINGS.md#e-50)).
The hundred and eleventh round asked what the message builder writes when the text it is given is unusual - 21
tests, 3 findings: a subject or a name that looks like an encoded word is read as another one
([E-46](FINDINGS.md#e-46)); a folded header line may be white space alone ([E-47](FINDINGS.md#e-47)); and
"john..doe@example.org" is written as it is, which is no address ([E-48](FINDINGS.md#e-48)).
The hundred and tenth round asked where a report goes, and an answer to a list, when the mailto URI that says so names an
internationalized domain, or several mailboxes - 50 tests, 7 findings: DMARC and TLS reports went to such a
domain in U-labels, and to no server without SMTPUTF8 ([R-26](FINDINGS.md#r-26), [T-20](FINDINGS.md#t-20)),
or, where another domain had to consent to them, nowhere ([R-27](FINDINGS.md#r-27)); an answer to the list
went to the author ([E-44](FINDINGS.md#e-44)); two mailboxes were taken for one
([R-28](FINDINGS.md#r-28)), and one for two ([E-45](FINDINGS.md#e-45)); and the error report on a domain with
many destinations had a line too long ([R-29](FINDINGS.md#r-29)). The hundred and ninth round asked what a server whose own name is configured in U-labels writes into the messages it
makes or signs - 38 tests, 5 findings: its bounces ([D-27](FINDINGS.md#d-27)), its DMARC reports
([R-25](FINDINGS.md#r-25)), its TLS reports ([T-19](FINDINGS.md#t-19)) and, with the signing domain or the
selector in U-labels, every message it signs ([O-51](FINDINGS.md#o-51)) had header fields in UTF-8, and
went to no server that does not offer SMTPUTF8; the Message-ID it adds to a submission was at a name that is
none ([S-98](FINDINGS.md#s-98)). Fixed in
[#590](https://github.com/Vanaheimr/Hermod/pull/590). The hundred and eighth round asked what a message writes into the DMARC reports on it - 18 tests, 4 findings: a control
character in a DKIM signature, which anybody can write, took the domain's aggregate report of the whole
period with it ([R-21](FINDINGS.md#r-21)); a failure report on a message with a header line of more than 998
octets ([R-23](FINDINGS.md#r-23)), or with 8-bit header fields ([R-22](FINDINGS.md#r-22)), was one the relay
did not hand to every server; and the header in it was not the message's where that was not UTF-8
([R-24](FINDINGS.md#r-24)). Fixed in
[#587](https://github.com/Vanaheimr/Hermod/pull/587). The hundred and seventh round asked which sessions of the relay a TLS report counts, and what it says of the policy
behind them - 14 tests, 5 findings: the session a report was delivered by was in the next one, so that
every report was the reason for another ([T-14](FINDINGS.md#t-14)); a domain whose enforce policy named
none of its MX hosts was not told ([T-17](FINDINGS.md#t-17)), nor one without a policy whose server
offered no STARTTLS ([T-18](FINDINGS.md#t-18)); the mx-host was not the policy's
([T-16](FINDINGS.md#t-16)); and the DKIM signature left out the two header fields of the report
([T-15](FINDINGS.md#t-15)). Fixed in
[#585](https://github.com/Vanaheimr/Hermod/pull/585). The hundred and sixth round asked what becomes of the mail when the relay cannot write to its queue for a while - 15
tests, 4 findings: a message whose attempt ended while the disk was full was never tried again
([O-48](FINDINGS.md#o-48)); one failure of the queue at a retry check ended the retries of every message
([O-49](FINDINGS.md#o-49)); a message that had arrived was sent again when that could not be noted
([O-50](FINDINGS.md#o-50)); and on Windows it takes no full disk for that, only somebody who reads the
entry ([S-97](FINDINGS.md#s-97)). Fixed in
[#579](https://github.com/Vanaheimr/Hermod/pull/579). The hundred and fifth round
asked what follows a STARTTLS answered with 220 when no TLS handshake does - 24 tests, 5 findings: the
relay and the server waited for the handshake without end ([O-45](FINDINGS.md#o-45),
[S-96](FINDINGS.md#s-96)); when it failed, a message with "TLS-Required: No" did not go out
([O-46](FINDINGS.md#o-46)), nor did any other to a next hop nothing asks TLS for
([O-47](FINDINGS.md#o-47)); and the TLS report named a certificate that is not trusted, or nothing at all
([T-13](FINDINGS.md#t-13)). Fixed in
[#567](https://github.com/Vanaheimr/Hermod/pull/567). The hundred and fourth round
asked what the timers of the two clients are for, and whether mail for a domain with a long name gets
into the queue - 24 tests, 4 findings: the submission client and the relay began the timer for a reply
again with every piece of it, so a server could keep them waiting without end
([C-33](FINDINGS.md#c-33), [O-44](FINDINGS.md#o-44)); the submission client gave a message sent by BDAT
the time of one command, however large it was ([C-34](FINDINGS.md#c-34)); and a message for a domain of
180 octets or more was refused with 451 at every try, for the name of its file in the queue
([S-95](FINDINGS.md#s-95)). Fixed in
[#552](https://github.com/Vanaheimr/Hermod/pull/552). The hundred and third round
asked when a recipient refused for now is tried again, and given up on, if the next hop took the other
recipients of the message or refused them for good - 12 tests, 2 findings: it was tried again at once,
or after a minute, not after the retry interval ([O-42](FINDINGS.md#o-42)), and once more when the
operator's limits were used up ([O-43](FINDINGS.md#o-43)). Fixed in
[#551](https://github.com/Vanaheimr/Hermod/pull/551). The hundred and second round
asked what is left of a message when the relay crashes or is stopped right after an attempt - 16
tests, 2 findings: a recipient refused for now, beside one that was accepted, was forgotten, neither
tried again nor reported ([O-41](FINDINGS.md#o-41)), and a bounce that was still to be written never
was ([D-26](FINDINGS.md#d-26)). Fixed in [#548](https://github.com/Vanaheimr/Hermod/pull/548). The hundred and first round
asked whose words a report has in its Diagnostic-Code - 19 tests, 2 findings: what the relay found
out itself, a next hop without 8BITMIME or without STARTTLS, was reported as an SMTP reply of that
host ([D-24](FINDINGS.md#d-24)), and a reply of several lines that refused the session was put on
one line ([D-25](FINDINGS.md#d-25)). Fixed in [#545](https://github.com/Vanaheimr/Hermod/pull/545). The hundredth round
asked whether a report gets back to a server that takes less than the message needed - 14 tests,
2 findings: a returned message with UTF-8 in its header fields went back unencoded to a server
without SMTPUTF8 ([D-22](FINDINGS.md#d-22)), and a report with 8-bit text or a line of more than
998 octets in it was lost at a server without 8BITMIME or BINARYMIME, so that the sender never
learned of the failure ([D-23](FINDINGS.md#d-23)). Fixed in [#542](https://github.com/Vanaheimr/Hermod/pull/542). A ninety-ninth round
asked whether a message is taken for an internationalized one when its UTF-8 is in the header
fields of its body parts only - 15 tests, 3 findings: the submission client and the relay sent a
message with an attachment named `Übung.txt` without SMTPUTF8, and to servers that do not offer it
([C-32](FINDINGS.md#c-32), [O-40](FINDINGS.md#o-40)), and its bounce returned it as message/rfc822
([D-21](FINDINGS.md#d-21)). Fixed in [#541](https://github.com/Vanaheimr/Hermod/pull/541). A ninety-eighth round
asked whether the postmaster gets mail that fails SPF or DMARC - 8 tests, 1 finding: it was refused
with 550 like mail to anybody else, where a client on a DNS blocklist is let through
([S-94](FINDINGS.md#s-94)). Fixed in [#540](https://github.com/Vanaheimr/Hermod/pull/540). A ninety-seventh round
asked whether every line in the header section of a submitted message is a header field - 9
tests, 1 finding: a line without a colon, a field name with a space, a control character or an
umlaut in it, none at all and the "From " line of an mbox file were relayed as they came
([S-93](FINDINGS.md#s-93)). Fixed in [#538](https://github.com/Vanaheimr/Hermod/pull/538). A ninety-sixth round
asked what the server reads in a message that begins with an empty line, and so has no header
section - 6 tests, 1 finding: it read the body as one, so that a signed message of somebody else
with an empty line in front was dkim=pass and dmarc=pass, and a submission without a From was
relayed ([S-92](FINDINGS.md#s-92)). Fixed in [#535](https://github.com/Vanaheimr/Hermod/pull/535). A ninety-fifth round
asked what becomes of the fields the server puts on top of a message whose first line begins with
white space - 6 tests, 1 finding: the line continued the last of them, so that the sender wrote
on in the server's own Received line, behind the "true" of X-DMARC-Quarantine, and behind the
Message-ID given to a submission ([S-91](FINDINGS.md#s-91)). Fixed in [#534](https://github.com/Vanaheimr/Hermod/pull/534). A ninety-fourth round
asked whether a submitted message goes on with two of a field RFC 5322 has once, or with a From
of two mailboxes and no Sender - 9 tests, 1 finding: two From, Sender, Reply-To, To or Cc fields,
and a From of two mailboxes without a Sender, went on as the client gave them, where RFC 5322
§3.6.2 has the Sender "MUST appear in the message" with such a From ([S-90](FINDINGS.md#s-90)). Fixed in [#533](https://github.com/Vanaheimr/Hermod/pull/533). A
ninety-third round
asked whether a submission goes on with address fields at single-label domains or of no RFC 5322
syntax - 15 tests, 1 finding: `To: <bob@intranet>`, `Cc: carol@intranet`, a Reply-To or a Sender
at a single-label domain, `To: bob@` or `To: <bob@remote.example` went on as the client gave them,
where RFC 6409 §4.2 has the MSA that examines or alters the message "ensure that all domains in
address header fields are fully qualified" ([S-89](FINDINGS.md#s-89)). Fixed in [#531](https://github.com/Vanaheimr/Hermod/pull/531). A ninety-second round
asked whether a submitted message goes on with a Date and a Message-ID of RFC 5322 - 11 tests, 1
finding: a Date in ISO 8601, a Message-ID without angle brackets or without an "@", an empty one,
or two of either, went on as the client gave them, where RFC 6409 §8 has "Any message forwarded or
delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]"
([S-88](FINDINGS.md#s-88)). Fixed in [#530](https://github.com/Vanaheimr/Hermod/pull/530). A ninety-first round
asked whether the postmaster at the server's own name is the server's - 5 tests, 1 finding:
`postmaster@mx.hermod.test`, the address the server stores `RCPT TO:<Postmaster>` for, was
refused as a relay, and a server that relays queued such mail to be relayed to itself, where RFC
5321 §4.5.1 has postmaster "a case-insensitive local name" ([S-87](FINDINGS.md#s-87)). Fixed in [#523](https://github.com/Vanaheimr/Hermod/pull/523). A ninetieth round
asked whether a domain literal of the server's own address is the server's - 6 tests, 1 finding:
`postmaster@[127.0.0.1]`, to a server the client reached at 127.0.0.1, was refused as a relay,
and a server that relays queued such mail to be sent to itself, where RFC 1123 §5.2.17 has "An
SMTP MUST accept and recognize a domain literal for any of its own IP addresses"
([S-86](FINDINGS.md#s-86)). Fixed in [#520](https://github.com/Vanaheimr/Hermod/pull/520). An eighty-ninth
round asked whether the postmaster in a quoted form is the postmaster - 8 tests, 1 finding:
`"postmaster"@hermod.test` and `"post\master"@hermod.test` were refused by a server whose
directory knows no such mailbox, and to a client a DNS blocklist names, where RFC 5321 §4.1.2
has "all quoted forms MUST be treated as equivalent" and §4.5.1 the postmaster "a
case-insensitive local name" ([S-85](FINDINGS.md#s-85)). Fixed in [#516](https://github.com/Vanaheimr/Hermod/pull/516). An eighty-eighth
round asked what a name with a label of more than 63 octets is in EHLO, HELO, MAIL and RCPT -
12 tests, 1 finding: such names were taken, and a message relayed to `bob@d{64}.example` was
queued for a domain that no DNS can have, where RFC 1035 §2.3.4 has "labels 63 octets or less"
and RFC 5321 §2.3.5 "Only resolvable, fully-qualified domain names"
([S-84](FINDINGS.md#s-84)). Fixed in [#512](https://github.com/Vanaheimr/Hermod/pull/512). An eighty-seventh
round asked what a domain of MAIL or RCPT in an SMTPUTF8 transaction is that is no U-label -
13 tests, 1 finding: `alice@ｈｅｒｍｏｄ.test` (fullwidth letters) and `alice@hermod。test` (an
IDEOGRAPHIC FULL STOP) were delivered to alice of hermod.test, where RFC 5891 §5.4 has a label
with a DISALLOWED code point or not in NFC "rejected prior to DNS lookup"
([S-83](FINDINGS.md#s-83)). Fixed in [#510](https://github.com/Vanaheimr/Hermod/pull/510). An eighty-sixth
round asked what an EHLO argument in brackets that is no address literal becomes in the
Received field - 11 tests, 1 finding: `[999.1.1.1]`, `[1.2.3]`, `[foo]` and `[IPv6:1::2::3]`
were taken and written into the field as its From-domain, where RFC 5321 §4.4 has a Domain or
an address-literal of §4.1.3 ([S-82](FINDINGS.md#s-82)). Fixed in [#509](https://github.com/Vanaheimr/Hermod/pull/509). An eighty-fifth
round asked what the end of data is answered with when the relay queue fails - 4 tests, 1
finding: the connection was closed without a reply, where RFC 5321 §3.8 lets a server close it
only after QUIT, a 421 or a timeout, and what was stored or queued before the failure stayed so;
the client sends the message again, and those recipients get it twice
([S-81](FINDINGS.md#s-81)). Fixed in [#508](https://github.com/Vanaheimr/Hermod/pull/508). An eighty-fourth
round asked what is delivered when the end of data is answered with 451 - 2 tests, 1 finding: a
store that failed for the second copy of a message was answered with 451, and the first copy
stayed delivered, where RFC 5321 §4.2.5 leaves the message with the client - which sends it
again ([S-80](FINDINGS.md#s-80)). Fixed in [#507](https://github.com/Vanaheimr/Hermod/pull/507). An eighty-third
round asked what a server that announces "SIZE 0" takes - 4 tests, 1 finding: a MaxMessageSize
of 0 was announced as "SIZE 0", no fixed maximum in RFC 1870 §3, and every message was refused
with 552 ([S-79](FINDINGS.md#s-79)). Fixed in [#506](https://github.com/Vanaheimr/Hermod/pull/506).
An eighty-second
round asked what an AUTH parameter of MAIL has to stand for - 8 tests, 1 finding: one that stood
for no mailbox, `nobody` or `alice@`, was taken with 250, where RFC 4954 §8 has it be a mailbox
or "<>" ([S-78](FINDINGS.md#s-78)). Fixed in [#505](https://github.com/Vanaheimr/Hermod/pull/505).
An eighty-first round
asked what a response with a bare CR or LF, or with an octet that is no UTF-8, does to the AUTH
exchange - 4 tests, 1 finding: it got 500 and the exchange went on, the next command read as the
response, where RFC 4954 §4 has it refused with 501 ([S-77](FINDINGS.md#s-77)). Fixed in [#504](https://github.com/Vanaheimr/Hermod/pull/504).
An eightieth round
asked which command of a client that has not authenticated the submission port refuses - 2
tests, 1 finding: it took MAIL and the RCPTs and refused only DATA, where RFC 6409 §4.3 has MAIL
refused with 530 ([S-76](FINDINGS.md#s-76)). Fixed in [#503](https://github.com/Vanaheimr/Hermod/pull/503).
A seventy-ninth
round asked what the server answers an empty response to the empty challenge of PLAIN and
SCRAM-SHA-256 - 4 tests, 1 finding: it sent the empty challenge again, as often as the empty
response came, and read the next command as a response ([S-75](FINDINGS.md#s-75)). Fixed in [#502](https://github.com/Vanaheimr/Hermod/pull/502).
A seventy-eighth
round asked what the server says first when a client chooses LOGIN - 2 tests, 1 finding: it
answered `AUTH LOGIN` with an empty `334 `, not with the "User Name" or "Username:" the mechanism
has it ask for ([S-74](FINDINGS.md#s-74)). Fixed in [#501](https://github.com/Vanaheimr/Hermod/pull/501).
A seventy-seventh
round asked what the server makes of the identity a client names - 10 tests, 2 findings: a
SCRAM user name was looked up as it was sent, not prepared with SASLprep, so `ju` and a combining
diaeresis `rgen` was no `jürgen` ([S-72](FINDINGS.md#s-72)), and a PLAIN message with a third NUL
signed in with the password before it ([S-73](FINDINGS.md#s-73)). Fixed in [#500](https://github.com/Vanaheimr/Hermod/pull/500).
A seventy-sixth round
asked what SASLprep makes of a password that mixes right-to-left characters with others - 17
tests, 1 finding: it read the bidirectional category "L" as the letters, so alef, prime, alef
failed the check and alef, Devanagari zero, alef passed it, and SCRAM hashed a password that
failed unprepared ([S-71](FINDINGS.md#s-71)). Fixed in [#498](https://github.com/Vanaheimr/Hermod/pull/498).
A seventy-fifth round
asked how the description of a List-Id reads when its phrase has several words, some of them in
quotes - 8 tests, 1 finding: `"Sales" "EU"` was `Sales" "EU` ([E-43](FINDINGS.md#e-43)). Fixed in [#497](https://github.com/Vanaheimr/Hermod/pull/497).
A seventy-fourth round
asked whether the server sends its MDN to each recipient when one of them has a local-part in
quotes that holds an "@" - 6 tests, 1 finding: `"a@b"@hermod.test` got no MDN, and every
recipient after it none either ([K-17](FINDINGS.md#k-17)). Fixed in [#496](https://github.com/Vanaheimr/Hermod/pull/496).
A seventy-third round
asked of which sender the "l" and "o" macros of SPF are when the local-part in quotes holds an
"@" - 7 tests, 1 finding: Hermod split the sender at its first "@", so for
`"a@b"@email.macro.test` `%{o}` was `b"@email.macro.test`, and a record that names the
sender's domain by it failed mail it lets through ([V-44](FINDINGS.md#v-44)). Fixed in [#493](https://github.com/Vanaheimr/Hermod/pull/493).
A seventy-second round
asked what is left of a display name in quotes that holds parentheses - 7 tests, 1 finding:
`MailboxAddress` took them for a comment, so `"Smith (Sales)" <smith@example.org>` was named
Smith and `"(none)"` nobody, in `MimeMessage`, in `EMail.Parse` and in the To of a reply
([E-42](FINDINGS.md#e-42)). Fixed in [#491](https://github.com/Vanaheimr/Hermod/pull/491).
A seventy-first round
asked whom an answer goes to when the mailboxes of the message differ in the case of their
local-parts alone - 7 tests, 1 finding: `MailReplies.Addressing` sent a reply to all to one of
`Smith@` and `smith@`, and took a message from `Alice@example.org` for its own when its own
address was `alice@example.org` ([E-41](FINDINGS.md#e-41)). Fixed in [#487](https://github.com/Vanaheimr/Hermod/pull/487).
A seventieth round
asked whether the MAIL command with which a message is relayed carries its priority - 6 tests,
1 finding: a message of priority 0 went to a next hop that announced MT-PRIORITY without the
parameter, whether it was sent with `MT-PRIORITY=0`, lowered to 0 by the server, or sent
without one ([Q-8](FINDINGS.md#q-8)). Fixed in [#485](https://github.com/Vanaheimr/Hermod/pull/485).
A sixty-ninth round
asked with which priority the reports on a message go out when the message came with
MT-PRIORITY - 8 tests, 1 finding: bounces, "delayed", "relayed" and "delivered" DSNs were
queued with priority 0, whatever priority the message had ([Q-7](FINDINGS.md#q-7)). Fixed in [#483](https://github.com/Vanaheimr/Hermod/pull/483).
A sixty-eighth round asked how two checks of .NET read what they are given - `$`,
which a regex matches before a final line feed too, and `String.StartsWith` with a string,
which compares by the culture - 11 tests, 2 findings: `MimeAttachment` took
`<logo@example.org\n>` for a Content-ID and wrote the line feed into the header
([E-40](FINDINGS.md#e-40)); `DsnGenerator.Reply` took `5\u200B50 No such user` for a reply
that begins with 550 and transcribed it without its code ([D-20](FINDINGS.md#d-20)). Fixed in [#480](https://github.com/Vanaheimr/Hermod/pull/480).
A sixty-seventh round asked how the digits of a date and of a next hop's status
code are read when they are digits of another script - 11 tests, 2 findings: a Date with its
time or zone in Arabic-Indic, Devanagari or fullwidth digits made `MimeDate.TryParse` throw, and
with it `MimeMessage.Parse` and `EMail.Parse` ([E-39](FINDINGS.md#e-39)); `5.1١.1` from a
next hop went into the Status field of a DSN as it was ([I-8](FINDINGS.md#i-8)). Fixed in [#478](https://github.com/Vanaheimr/Hermod/pull/478).
A sixty-sixth round asked how the numbers of three grammars are read when they carry a
sign, a space or a leading zero - 19 tests, 3 findings: the SCRAM-SHA-256 client took
`i=+4096`, `i= 4096` and `i=04096` for 4096 and signed in, and answered `i=0` and `i=-1` with
QUIT, not "*" ([C-31](FINDINGS.md#c-31)); `filename*00="evil.exe"` took the place of
`filename*0="report.pdf"`, and `title*01` and `title*+1` were joined to `title*0`
([E-38](FINDINGS.md#e-38)); an ARC set whose i= was written `+1` passed as the set of
instance 1 ([A-14](FINDINGS.md#a-14)). Fixed in [#476](https://github.com/Vanaheimr/Hermod/pull/476).
A sixty-fifth round asked how the server reads and writes, and the clients write, a
lowered MT-PRIORITY under a culture whose minus sign is not the ASCII hyphen-minus - 14 tests,
2 findings: a server under he-IL, fa-IR or ar-SA took MT-PRIORITY=-3 for 0, and one under sv-SE
wrote `PRIORITY −3` with U+2212 into the Received field ([Q-5](FINDINGS.md#q-5)); the clients
wrote `MT-PRIORITY=−3` under sv-SE, and a mark of direction before the minus under he-IL, fa-IR
and ar-SA - non-ASCII in MAIL, which a server that checks the grammar refuses
([Q-6](FINDINGS.md#q-6)). Fixed in [#475](https://github.com/Vanaheimr/Hermod/pull/475).
A sixty-fourth round asked where the close delimiter of a DSN goes after a returned
message whose last line is a control character, when two List-Id fields name one list, and how
`<` and `>` order two addresses - 24 tests, 3 findings: the close delimiter came right after a
last line of a DOS end-of-file, an ESC, a DEL, a U+200B or a U+00AD, not at the beginning of a
line ([D-19](FINDINGS.md#d-19)); `ListId` took `<dev.lists.example.org>` and
`<Dev.Lists.EXAMPLE.org>`, or one identifier under two names, for two lists
([E-36](FINDINGS.md#e-36)); `bob@MAIL.EXAMPLE` was greater than `bob@mail.example`, one
mailbox, and `<` ordered `Smith@` and `smith@` otherwise than `CompareTo`
([E-37](FINDINGS.md#e-37)). Fixed in [#473](https://github.com/Vanaheimr/Hermod/pull/473).
A sixty-third round asked what `EMail` reads of the fields of a message under the
Turkish and the Azerbaijani culture, where the lower case of "I" is "ı", and when two addresses
are one mailbox - 23 tests, 3 findings:
`EMail.Parse` read no Message-ID, not even of "Message-ID:" as RFC 5322 writes it, and a field
asked for by name was not found in another case ([E-34](FINDINGS.md#e-34)); a request
`DISPOSITION-NOTIFICATION-TO:` had no read receipt, and a receipt named no Message-ID written in
lower case ([K-16](FINDINGS.md#k-16)); `SimpleEMailAddress` took `Smith@` and `smith@` for one
mailbox, and under the Turkish culture `bob@MAIL.EXAMPLE` and `bob@mail.example` for two
([E-35](FINDINGS.md#e-35)). Fixed in [#470](https://github.com/Vanaheimr/Hermod/pull/470).
A sixty-second round asked how DKIM canonicalizes a body "simple" whose last line is a
control character - 18 tests, 3 findings: a DOS end-of-file, an ESC or a DEL on the last line was
no line to the comparison that looked for the empty lines at the end, so a valid signature over
such a body failed at the verifier ([V-43](FINDINGS.md#v-43)), the signer wrote a body hash no
other verifier comes to ([P-7](FINDINGS.md#p-7)), and an ARC chain sealed so failed
([A-13](FINDINGS.md#a-13)). Fixed in [#467](https://github.com/Vanaheimr/Hermod/pull/467).
A sixty-first round asked what `EMail.ToText` writes back of a message `EMail.Parse`
read, and what a read receipt makes of a folded request - 12 tests, 3 findings: a field read on
short lines came back as one line of up to 1778 characters ([E-32](FINDINGS.md#e-32)); of
several fields of one name - two Received, two Comments - one came back, and the fields in an
order of their own ([E-33](FINDINGS.md#e-33)); a Disposition-Notification-To folded onto short
lines became a To: line of 1499 characters in the MDN the server sends ([K-15](FINDINGS.md#k-15)).
Fixed in [#465](https://github.com/Vanaheimr/Hermod/pull/465).
A sixtieth round asked what a read receipt takes from the subject of the message, and
how it is dated - 12 tests, 3 findings: the subject went into the header of the receipt as it was
decoded, and an encoded word with CR LF made a header field of its own - a Bcc, a
Disposition-Notification-To - also in the MDNs the server sends on its own
([K-12](FINDINGS.md#k-12)); a subject in encoded words came out as 8-bit text in the header
([K-13](FINDINGS.md#k-13)); the receipt was dated with the obsolete zone "GMT"
([K-14](FINDINGS.md#k-14)). Fixed in [#462](https://github.com/Vanaheimr/Hermod/pull/462).
A fifty-ninth round asked what the server puts into its Received line of the name the
reverse DNS gives the client's address - 7 tests, 1 finding: the name of the PTR record went in as
it was, and a PTR record with CR LF in a label - which RFC 2181 §11 allows, and which the owner of
the address writes - made a header field of its own in every message from that address, where RFC
5321 §4.4 has `TCP-info = address-literal / ( Domain FWS address-literal )`
([S-70](FINDINGS.md#s-70)). Fixed in [#458](https://github.com/Vanaheimr/Hermod/pull/458).
A fifty-eighth round asked what the submission client does with the reply to the EHLO it
sends again inside TLS - 5 tests, 1 finding: a server that answered it with `554 5.7.1 Not you`,
421, 451 or 550 had opened no session there, and the client went on with MAIL, RCPT and DATA all
the same, where RFC 3207 §4.2 resets the session to the greeting with the handshake and RFC 5321
§4.1.1.1 has it that "a client MUST issue HELO or EHLO before starting a mail transaction"
([C-30](FINDINGS.md#c-30)). Fixed in [#452](https://github.com/Vanaheimr/Hermod/pull/452).
A fifty-seventh round turned the mailbox grammar to the two clients - 14 tests, 2
findings: an envelope address an application handed the submission client with CR LF in it went
into MAIL and RCPT as it was, so that `you@scripted.test` CR LF `RCPT TO:<postmaster` named the
server a second recipient, where RFC 5321 §4.1.2 says control characters "MUST NOT be used in MAIL
or RCPT commands" ([C-29](FINDINGS.md#c-29)); and the relay did the same with the envelope given
to `MailSender.SendDirectAsync` ([O-39](FINDINGS.md#o-39)). Both fixed in [#448](https://github.com/Vanaheimr/Hermod/pull/448).
A fifty-sixth round read the mailbox of a path with the grammar of RFC 5321 §4.1.2 -
21 tests, 2 findings: a local part that is no Dot-string - `a..b`, `.alice`, `alice.`,
`john doe`, `a,b` - was taken in MAIL and RCPT, where `Local-part = Dot-string / Quoted-string`
([S-68](FINDINGS.md#s-68)); and so was a domain that is no Domain - an empty label, a hyphen at
either end of a label, an underscore, nothing after the "@", no "@" at all -, where `Domain =
sub-domain *("." sub-domain)` and only `<Postmaster>` goes without one ([S-69](FINDINGS.md#s-69)). Both fixed in [#444](https://github.com/Vanaheimr/Hermod/pull/444).
A fifty-fifth round tested two ends of an exchange the earlier rounds took for
granted - 6 tests, 2 findings: the ARC sealer wrote the AAR of a hop that authenticated nothing
as `i=1; forwarder.example`, where RFC 8601 §2.2 has a result or "none" follow the authserv-id
([A-12](FINDINGS.md#a-12)); and the submission client signed in to a SCRAM server whose
server-first-message carried m=, which RFC 5802 §5.1 says "MUST cause authentication failure"
([C-28](FINDINGS.md#c-28)). Both fixed in [#441](https://github.com/Vanaheimr/Hermod/pull/441).
A fifty-fourth round read the receiver's own Authentication-Results field with the
grammar of RFC 8601 §2.2 - 16 tests, 2 findings: an address literal of the reverse-path or of
From: was written as a bare pvalue, `smtp.mailfrom=[127.0.0.1]`, where a pvalue is a token, a
quoted-string or a domain-name "excluding address-literal" ([S-66](FINDINGS.md#s-66)); and the d=
of a signature that did not verify went into header.d as it was, so that
`d=evil.example dkim=pass header.d=bank.example` wrote a DKIM pass for bank.example into the
field, where RFC 6376 §3.5 has d= be a domain-name ([S-67](FINDINGS.md#s-67)). Both fixed in [#437](https://github.com/Vanaheimr/Hermod/pull/437).
A fifty-third round tested what the server takes of the DSN extension beyond the
syntax of its parameters - 9 tests, 2 findings: a command line of 1036 characters, which RFC 3461
§5.4 says a conforming MTA "MUST be able to accept", was refused as too long
([S-64](FINDINGS.md#s-64)); and an ENVID or ORCPT that stood for CR LF, a NUL or octets beyond
US-ASCII was taken, where §4.4 and §4.2 allow "printable (graphic and white space) characters
from the US-ASCII [4] repertoire" and §5.1 asks for 501 ([S-65](FINDINGS.md#s-65)). Both fixed in [#430](https://github.com/Vanaheimr/Hermod/pull/430).
A fifty-second round tested what the reports say of DANE and of the time they cover -
8 tests, 3 findings: a secure TLSA RRset none of whose records was usable was reported as a
success under no-policy-found, where RFC 8460 §4.3.2.1 has `tlsa-invalid`
([T-11](FINDINGS.md#t-11)); a TLS report covered the time since the last one, where §4.1 asks for
"a full day, from 00:00-24:00 UTC" ([T-12](FINDINGS.md#t-12)); and an aggregate report's period
began and ended whenever the reporter ran, where RFC 7489 §7.2 asks to "adhere to hour boundaries"
([R-20](FINDINGS.md#r-20)). All three fixed in [#424](https://github.com/Vanaheimr/Hermod/pull/424).
A fifty-first round tested tags of the DMARC record whose value is outside the syntax
of RFC 7489 §6.4, which §6.3 discards "in favor of default values (if any)" - 13 tests, 2
findings: a pct= with a sign was read as a number, pct=-1 or pct=+0 quarantining what p=reject
should reject ([V-42](FINDINGS.md#v-42)); and a fo= outside its syntax - fo=ds, fo=2 - asked for
no failure report at all, where the default, 0, reports a DMARC failure
([R-19](FINDINGS.md#r-19)). Both fixed in [#421](https://github.com/Vanaheimr/Hermod/pull/421).
A fiftieth round read what a record of the DMARC aggregate report says of its messages
- 8 tests, 2 findings: a record had one dkim result at most, of a passing signature - a signature
that failed was not reported, nor a second one that passed -, where RFC 7489 §7.2 asks for "The
identifier evaluated by DKIM and the DKIM result, if any" and Appendix C allows "multiple DKIM
signatures" ([R-17](FINDINGS.md#r-17)); and a disposition the pct= sampled out gave no reason,
where Appendix C has `sampled_out` ([R-18](FINDINGS.md#r-18)). Both fixed in [#416](https://github.com/Vanaheimr/Hermod/pull/416).
A forty-ninth round tested what the queue does with a message for one of the server's
own domains, which it stores here since `a552e3ca` - 7 tests, 3 findings: a queued message that
came with a Return-Path was stored with two, where RFC 5321 §4.4 wants "exactly one return path"
([O-37](FINDINGS.md#o-37)); a message the mail store could not take was never given up on and
its sender never told, past any give-up time (§4.5.4.1, §6.1) ([O-38](FINDINGS.md#o-38)); and
the DSN of a message stored here said "relayed", with a Remote-MTA "local mail store", where RFC
3461 §5.2.2 has "delivered" ([D-18](FINDINGS.md#d-18)). All three fixed in [#413](https://github.com/Vanaheimr/Hermod/pull/413).
A forty-eighth round read the failure reports the server sends for what they say
about the failure - 7 tests, 2 findings: a DKIM failure report said `Auth-Failure: signature`
of a body hash that did not match and of a revoked key, where RFC 6591 §3.3 has "bodyhash" and
"revoked" ([R-15](FINDINGS.md#r-15)); and a failure report had one SPF-DNS field, none for the
record a redirect= or an include: named, where RFC 6591 §3.2.6 wants one "for every SPF record
[SPF] used to obtain the SPF result" ([R-16](FINDINGS.md#r-16)). Both fixed in [#411](https://github.com/Vanaheimr/Hermod/pull/411).
A forty-seventh round went on with ARC as DKIM - 17 tests, 2 findings: an ARC set
whose d= or s= is in U-labels failed, its key looked up under the UTF-8 octets read as Latin-1
instead of the A-labels (RFC 8617 §4.1.4, RFC 8616 §3) ([A-10](FINDINGS.md#a-10)); and the
values of the tags of an AMS and an AS were not checked as DKIM's - a t= of letters, an x= not
after t=, an l= longer than the body, a q= of no known method passed (RFC 6376 §3.5, §6.1.1)
([A-11](FINDINGS.md#a-11)). Both fixed in [#402](https://github.com/Vanaheimr/Hermod/pull/402).
A forty-sixth round tested the signatures of an ARC set as DKIM's (RFC 8617 §4.1.2,
§4.1.3, §5.2) - 16 tests, 2 findings: the key of an ARC signature was taken without the checks
of a DKIM key - a chain sealed with a key of 512 bits passed (RFC 8301 §3.2), as did one whose
key record says h=sha1, s=other or k=ed25519 (RFC 6376 §6.1.2, §3.6.1)
([A-8](FINDINGS.md#a-8)); and an ARC set DKIM would not take passed - an AMS or an AS without
a=, an AMS that does not sign From (RFC 6376 §6.1.1) ([A-9](FINDINGS.md#a-9)). Both fixed in
[#399](https://github.com/Vanaheimr/Hermod/pull/399).
A forty-fifth round tested the addresses of RFC 5322 §3.4 as Hermod reads them, and
the author's among them, whose domain DMARC evaluates (RFC 7489 §6.6.1) - 16 tests, 2 findings:
an address whose quoted local-part holds a "<" or a ">" was not read, although "<" and ">" are
qtext (RFC 5322 §3.2.4) - `"a<b"@victim.example` was no address at all
([E-31](FINDINGS.md#e-31)); and an author the parser could not read was not checked by DMARC -
a message from `"ceo<x"@` a domain with p=reject was delivered with `dmarc=none`, and beside a
second author DMARC passed on that one, while a reader is shown the first
([V-41](FINDINGS.md#v-41)). Both fixed in
[#392](https://github.com/Vanaheimr/Hermod/pull/392).
A forty-fourth round tested the identities SPF checks (RFC 7208 §2.3, §2.4, §4.3) - 13
tests, 2 findings: a domain of a single label was looked up and evaluated, although
check_host() "immediately returns the result "none"" for a domain that "is not a multi-label
domain name" (§4.3) - a sender at `workstation` was refused with 5.7.23
([V-39](FINDINGS.md#v-39)); and the HELO identity was checked only for a null reverse-path,
although "It is RECOMMENDED that SPF verifiers ... also separately check the "HELO" identity"
(§2.3) ([V-40](FINDINGS.md#v-40)). Both fixed in
[#388](https://github.com/Vanaheimr/Hermod/pull/388). The relay's fallback to HELO, tried by hand against a next
hop that refuses EHLO, sent no parameter, no 8-bit message and no REQUIRETLS message.
A forty-third round tested the opening of a session with HELO and the code of a command
line that is too long - 4 tests, 2 findings: the reply to HELO did not name the server, although
"The SMTP server identifies itself to the SMTP client in the connection greeting reply and in
the response to this command" (RFC 5321 §4.1.1.1) ([S-62](FINDINGS.md#s-62)); and a command
line that is too long was answered with 5.5.6, RFC 4954's code for an authentication exchange
line that is too long, not with X.5.2 "Syntax error" (RFC 3463 §3.6) ([S-63](FINDINGS.md#s-63)). Both fixed in
[#383](https://github.com/Vanaheimr/Hermod/pull/383).
A forty-second round tested the DNS blocklists of RFC 5782 as the server asks them -
what an answer means, a TXT record without an A record, a list that names 127.0.0.1, which no
list may (§5) - 9 tests, 2 findings: an A record outside 127.0.0.0/8 or in 127.255.255.0/24 did
not list the client, although "A client MUST interpret any returned A record as meaning that an
address or domain is listed" (§6) ([S-60](FINDINGS.md#s-60)); and a list that answers every
name with 127.0.0.2 was used, so that every client was refused - the test entries 127.0.0.2
and 127.0.0.1 "SHOULD" be checked to tell such a list ([S-61](FINDINGS.md#s-61)). Both fixed
in [#382](https://github.com/Vanaheimr/Hermod/pull/382). The listed
client of the earlier blocklist tests is now 127.0.0.9, so that the list they ask is one as
§5 has it. The null MX of RFC 7505 got its first 6 tests, without a finding: a domain that
publishes "MX 0 ." is a permanent failure at once, 556 5.1.10, with no host looked up; a
relayed message for it bounces at its first attempt; a bounce to a sender there is disposed
of; and SPF's mx mechanism does not match it.
A forty-first round tested the case of what SMTP says (RFC 5321 §2.4) - the
keywords and values of the parameters, the local-part of a mailbox on the server, in the relay
and its reports, in the submission client and the message builder, the postmaster (§4.5.1) -
30 tests, 2 findings: two recipients whose local-parts differed in case alone, `Smith` and
`smith`, were one, so that one of them got nothing - in the submission client and in a message
an application gives the relay ([C-27](FINDINGS.md#c-27)), and in the RCPT TO the message
builder names ([E-30](FINDINGS.md#e-30)). Both fixed in
[#377](https://github.com/Vanaheimr/Hermod/pull/377).
A fortieth round tested MTA-STS (RFC 8461) further - the media type of a policy, the
refresh of a cached one, the report of a fetch that fails - 14 tests, 4 findings: a cached
policy was not refreshed before it expired, so that a policy host kept from answering at that
moment removed the policy ([M-9](FINDINGS.md#m-9)); a policy without a media type counted
([M-10](FINDINGS.md#m-10)), and one with a charset parameter other than UTF-8 or US-ASCII did
not ([M-11](FINDINGS.md#m-11)); a fetch that failed while a cached policy applied went
unreported ([T-10](FINDINGS.md#t-10)). All four fixed in
[#376](https://github.com/Vanaheimr/Hermod/pull/376).
A thirty-ninth round tested address literals (RFC 5321 §4.1.3) on the server and in
the relay - 28 tests, 6 findings: the server took a path with no address literal -
[300.1.1.1], [1.2.3], an unclosed bracket ([S-59](FINDINGS.md#s-59)) -, and the relay delivered
to what is no address literal as the platform reads an address, [127.1] to 127.0.0.1
([O-34](FINDINGS.md#o-34)), sent the host of a literal the literal as its name in SNI
([O-35](FINDINGS.md#o-35)), and checked its certificate against the literal's text, so that
no certificate for its address matched ([O-36](FINDINGS.md#o-36)); an IPv6 literal was looked
up as a domain - for TLSA records, whose lookup failed and delayed the message whenever DANE is
on ([N-10](FINDINGS.md#n-10)), and for an MTA-STS policy ([M-8](FINDINGS.md#m-8)). All six fixed in
[#372](https://github.com/Vanaheimr/Hermod/pull/372).
A thirty-eighth round tested DANE-TA as the certification path from the trust anchor
(RFC 6698 §2.1.1), the names of the server certificate (RFC 7672 §3.2.3), and an MX lookup
whose answer does not validate (§2.1.2) - 12 tests, 2 findings: DANE-TA took the anchor's
place in the chain for a certification path, and accepted a certificate the anchor did not
sign, one issued by a certificate that is no authority, and an expired one
([N-8](FINDINGS.md#n-8)), and a "bogus" MX answer was used as any other, not a reason to delay
([N-9](FINDINGS.md#n-9)). Both fixed in
[#371](https://github.com/Vanaheimr/Hermod/pull/371).
A thirty-seventh round tested the names DANE authenticates a next hop by (RFC 7672
§2.2.2, §3.2.2, §8.1) - 10 tests, 2 findings: a smart host that is a CNAME was looked up for
TLSA records under its own name only, and named so in SNI, so that TLSA records at its
expanded name did not apply ([N-7](FINDINGS.md#n-7)), and after an MX lookup that was not
secure the next-hop domain still counted as a reference identifier of a DANE-TA name check
([N-6](FINDINGS.md#n-6)). Both fixed in
[#370](https://github.com/Vanaheimr/Hermod/pull/370). The round also ends the occasional DANE-TA failures on Windows: the
scripted server waits until Windows builds the chain it sends.
A thirty-sixth round tested the TLS report on its way and what it says of an MTA-STS
policy that could not be had (RFC 8460 §4.3, §5.3, RFC 8461 §3.3) - 13 tests, 4 findings: a
report sent by SMTP honored MTA-STS and DANE failures, and waited for a next hop whose TLS
failed its policy ([T-7](FINDINGS.md#t-7)), a policy that could not be fetched or was not valid
was reported as no policy and a success ([T-8](FINDINGS.md#t-8)), a certificate-not-trusted or
validation-failure had no failure-reason-code ([T-9](FINDINGS.md#t-9)), and a policy host that
failed was asked again at every delivery ([M-7](FINDINGS.md#m-7)). All four fixed in
[#366](https://github.com/Vanaheimr/Hermod/pull/366).
A thirty-fifth round tested the macros of an SPF record as check_host() expands them
(RFC 7208 §7.1, §7.3) - 15 tests, 3 findings: an upper-case R reversed nothing, a DIGIT of 0
was no error and one of twenty digits a temperror ([V-36](FINDINGS.md#v-36)), a "/" as
delimiter in the domain-spec of a or mx was a permerror ([V-37](FINDINGS.md#v-37)), and %{p}
was "unknown" also for a client with a validated name ([V-38](FINDINGS.md#v-38)). All three
fixed in [#362](https://github.com/Vanaheimr/Hermod/pull/362).
A thirty-fourth round tested the values of the optional tags of a DKIM-Signature as
the verifier reads them (RFC 6376 §3.5, §6.1.1) - 16 tests, 3 findings: the verifier read none
of t=, x=, l= and q=, so a signature with a t= or x= that is no number or an x= not after its
t= ([V-33](FINDINGS.md#v-33)), an l= that is no number or larger than the body
([V-34](FINDINGS.md#v-34)), or a q= that names no query method it knows
([V-35](FINDINGS.md#v-35)) was dkim=pass, not permerror. All three fixed in
[#353](https://github.com/Vanaheimr/Hermod/pull/353).
A thirty-third round tested the header fields the DKIM signer and the ARC sealer
sign (RFC 6376 §5.4, §5.4.2, RFC 8617 §4.1.2) - 9 tests, 2 findings: the signer signed From only
when the configuration named it, so without it every signature was one no verifier takes
([P-6](FINDINGS.md#p-6)), and the ARC sealer's AMS did the same ([A-7](FINDINGS.md#a-7)).
Both fixed in [#352](https://github.com/Vanaheimr/Hermod/pull/352).
A thirty-second round tested the results of a DKIM signature that neither passes nor
fails its verification (RFC 6376 §6.1.1, §6.1.2, RFC 8601 §2.7.1) and what DMARC makes of them
(RFC 7489 §6.6.2) - 17 tests, 2 findings: a DNS error at the lookup of the key was "no key", so
the signature failed instead of giving temperror, and p=reject refused the author's own signed
mail while the DNS was down ([V-31](FINDINGS.md#v-31)); and a signature that could not be
evaluated - a required tag missing, no key record - was dkim=fail, not permerror
([V-32](FINDINGS.md#v-32)). Both fixed in
[#349](https://github.com/Vanaheimr/Hermod/pull/349).
A thirty-first round tested white space as DKIM has it (RFC 6376 §2.8, §3.4, §3.5),
in the verifier, the signer and ARC - 31 tests, 5 findings: the relaxed canonicalization took
the octets 0xA0 and 0x85 and a form feed for white space, so a valid signature over a line in
Polish, Russian or French that ends in ą, х or à failed ([V-29](FINDINGS.md#v-29)), and the
signer made the same mistake, so such a mail relayed through Hermod left with a signature that
fails everywhere ([P-4](FINDINGS.md#p-4)); a bh= with white space in it did not verify
([V-30](FINDINGS.md#v-30)); the ARC-Message-Signature was not read as a DKIM-Signature - no c=
was relaxed/relaxed, c=relaxed was relaxed/relaxed ([A-6](FINDINGS.md#a-6)); and a signer
configured with c=relaxed hashed the body relaxed ([P-5](FINDINGS.md#p-5)). All five fixed in
[#346](https://github.com/Vanaheimr/Hermod/pull/346).
A thirtieth round tested the tags of a DKIM-Signature and of a key record as the
verifier of inbound mail reads them (RFC 6376 §3.2, §3.5, §3.6.1) - 13 tests, 3 findings:
c=relaxed was read as relaxed/relaxed, not relaxed/simple, so a valid signature over a body
with two spaces in a line failed, and white space put into a signed body went unnoticed
([V-26](FINDINGS.md#v-26)); a DKIM-Signature with a tag named twice was taken, the last value
applied - `d=author.test; d=signer.test` verified for signer.test ([V-27](FINDINGS.md#v-27));
and a key record with v=DKIM1 after another tag, or with a tag named twice, was used
([V-28](FINDINGS.md#v-28)). All three fixed in
[#343](https://github.com/Vanaheimr/Hermod/pull/343).
A twenty-ninth round tested what RFC 6409 asks of the server as the Message
Submission Agent, when it relays or delivers a signed-in client's message itself - 9 tests, 3
findings: a submitted message without Date or From, or with a From that names no domain, went
on as it was, where §8 says it "MUST conform to the requirements of [MESSAGE-FORMAT]"
([S-56](FINDINGS.md#s-56)); one without a Message-ID got none (§8.3, [S-57](FINDINGS.md#s-57));
and a single-label domain in MAIL or RCPT was taken, the message queued for "intranet"
(§4.2, [S-58](FINDINGS.md#s-58)). All three fixed in
[#340](https://github.com/Vanaheimr/Hermod/pull/340).
A twenty-eighth round tested the BDAT command (RFC 3030 §2) as its grammar has it,
and the commands between two chunks of one message - 13 tests, 3 findings: a BDAT whose size
could not be read - LAST where the size goes, a negative size, one of 20 digits - was answered
with 501, and its chunk read as commands ([S-54](FINDINGS.md#s-54)); a BDAT with an argument
outside the grammar - an end-marker other than LAST, an argument after it, a size with a
sign - was taken as a chunk ([S-53](FINDINGS.md#s-53)); and a RCPT after the first chunk was
taken, and the message went to its recipient too ([S-55](FINDINGS.md#s-55)). All three fixed
in [#338](https://github.com/Vanaheimr/Hermod/pull/338).
A twenty-seventh round tested the sizes of RFC 5321 §4.5.3.1 on the server - 7
tests, 2 findings: an EHLO name or a path longer than RFC 5321 allows was taken, and written
into a Received, Return-Path or Final-Recipient line of more than 998 characters
([S-51](FINDINGS.md#s-51)); and EHLO and HELO repeated such a name in a reply line of more
than 512 octets ([S-52](FINDINGS.md#s-52)). Both fixed in
[#335](https://github.com/Vanaheimr/Hermod/pull/335).
A twenty-sixth round tested what the relay's reports say of the next hop - 9
tests, 2 findings: a multi-line reply lost the reply codes of its lines in Diagnostic-Code,
and three long reply lines made a line of more than 998 characters ([D-16](FINDINGS.md#d-16));
and a smart host given as an address was the Remote-MTA "dns; 127.0.0.1", where RFC 3461
§9.3 asks for a domain-literal, "[127.0.0.1]" ([D-17](FINDINGS.md#d-17)). Both fixed in
[#334](https://github.com/Vanaheimr/Hermod/pull/334).
A twenty-fifth round tested the reports Hermod sends in answer to a message - 9
tests, 3 findings: a DMARC failure report was sent in answer to an ARF report - a failure
report or an abuse report that itself failed DMARC ([R-13](FINDINGS.md#r-13)); the failure
report was labelled Auto-Submitted: auto-generated, which RFC 3834 forbids for a direct
response ([R-14](FINDINGS.md#r-14)); and a recipient named in two RCPT commands was sent two
MDNs ([K-11](FINDINGS.md#k-11)). All three fixed in
[#332](https://github.com/Vanaheimr/Hermod/pull/332).
A twenty-fourth round tested binary data on the wire - a line of more than 998
octets, a NUL - and BODY=BINARYMIME over BDAT (RFC 3030 §3) - 14 tests, 4 findings: the
submission client sent binary data declared BODY=8BITMIME to a server that offers BINARYMIME
([C-25](FINDINGS.md#c-25)), and to a server without BINARYMIME at all
([C-26](FINDINGS.md#c-26)); the relay sent it to a next hop without BINARYMIME
([O-32](FINDINGS.md#o-32)), and as DATA to one that offers it ([O-33](FINDINGS.md#o-33)). All
four fixed in [#331](https://github.com/Vanaheimr/Hermod/pull/331).
A twenty-third round tested when the relay tries again, and how many copies it
sends (RFC 5321 §4.5.4.1) - 12 tests, 4 findings: a next hop that refused the session for now
was tried again at once for the next message to it ([O-28](FINDINGS.md#o-28)); the retry
intervals and the give-up time could not be configured ([O-29](FINDINGS.md#o-29)); a message
refused for now could be tried again after 27 minutes ([O-30](FINDINGS.md#o-30)); and
recipients at one domain written two ways got a copy each ([O-31](FINDINGS.md#o-31)). All
four fixed in [#329](https://github.com/Vanaheimr/Hermod/pull/329).
A twenty-second round tested what a part is when the reader does not know its
subtype, and the message a message carries - 18 tests, 4 findings: a text of a subtype the
reader does not know was an attachment, so a text/markdown mail had no body
([E-26](FINDINGS.md#e-26)); a message part of a subtype it does not know was lost
([E-27](FINDINGS.md#e-27)); an attached message with UTF-8 in its header was written
message/rfc822, not message/global ([E-28](FINDINGS.md#e-28)); and one with a line over 998
octets or a NUL was written 7bit or 8bit, not binary ([E-29](FINDINGS.md#e-29)). All four
fixed in [#326](https://github.com/Vanaheimr/Hermod/pull/326).
A twenty-first round tested what an answer takes from the message it answers and
the list it came through - 18 tests, 4 findings: the subject of a reply to a list's post had
two "Re: " ([E-22](FINDINGS.md#e-22)); white space inside the angle brackets of List-Post
lost the list ([E-23](FINDINGS.md#e-23)); List-Post was read for the first mailto anywhere
in it, a comment's too ([E-24](FINDINGS.md#e-24)); and the older builder wrote List-Post's
mailto URL with "?", "#", "%" and "/" as they are ([E-25](FINDINGS.md#e-25)). All four
fixed in [#318](https://github.com/Vanaheimr/Hermod/pull/318).
A twentieth round tested the parts an HTML mail refers to, and what a part is
for - 15 tests, 5 findings: a Content-ID with a comment was not read as a msg-id, so the
part a cid: URL names, and the root of a multipart/related, were not found
([E-17](FINDINGS.md#e-17)); a part of a disposition type the reader does not know was lost
([E-18](FINDINGS.md#e-18)); a text marked inline with a file name was taken for an
attachment ([E-19](FINDINGS.md#e-19)); a Content-ID was written whether it was a msg-id or
not, a non-ASCII character as "?" ([E-20](FINDINGS.md#e-20)); and a multipart/related was
written without its type parameter ([E-21](FINDINGS.md#e-21)). All five fixed in
[#317](https://github.com/Vanaheimr/Hermod/pull/317).
A nineteenth round tested where the DMARC and the TLS-RPT reporter send a report
and what the DMARC failure report says of the message - 17 tests, 7 findings: a line break
in a rua, ruf or TLS-RPT rua URI went into the report as a header field of its own and
into its recipient, and from there into RCPT TO ([R-8](FINDINGS.md#r-8),
[T-5](FINDINGS.md#t-5)); a mailto URI was taken for an address, percent-encoding and
header fields and all ([R-9](FINDINGS.md#r-9), [T-6](FINDINGS.md#t-6)); a line break in
the SPF record made a field of the failure report of its own ([R-10](FINDINGS.md#r-10));
Original-Mail-From was no reverse-path ([R-11](FINDINGS.md#r-11)); and an IPv6 Source-IP
no IPv6 address literal ([R-12](FINDINGS.md#r-12)). All seven fixed in
[#316](https://github.com/Vanaheimr/Hermod/pull/316).
An eighteenth round
tested the store a server keeps local mail in when it is given
none of its own - 10 tests, 3 findings: the SPF record of the sender's domain went into the
stored header as DNS gave it, so a line break in it made a header field of its own -
"X-DMARC-Result: Pass" - and an empty line ended the header ([S-48](FINDINGS.md#s-48)); the
store's own fields went before the Return-Path ([S-49](FINDINGS.md#s-49)); and a message
whose Message-ID was too long for a file name could not be stored ([S-50](FINDINGS.md#s-50)).
All three fixed in [#312](https://github.com/Vanaheimr/Hermod/pull/312).
A seventeenth round
tested DSN as the submission client and the relay ask for it when an application hands them
a message - 15 tests, 3 findings: ENVID went on MAIL as the caller gave it, not as xtext, so
a line break in it made a command of its own - a recipient the sender did not name
([C-22](FINDINGS.md#c-22)); RET without NOTIFY and ENVID was left out
([C-23](FINDINGS.md#c-23)); and NOTIFY=NEVER could not be asked for
([C-24](FINDINGS.md#c-24)). All three fixed in [#311](https://github.com/Vanaheimr/Hermod/pull/311).
A sixteenth round
tested SMTPUTF8 as the submission client uses it - 7 tests, 2 findings: the client sent an
internationalized message - UTF-8 addresses in MAIL and RCPT, UTF-8 in the header - to a
server that does not offer SMTPUTF8 ([C-20](FINDINGS.md#c-20)), and asked for SMTPUTF8 for
a message whose only non-ASCII octets are in an 8-bit body ([C-21](FINDINGS.md#c-21)).
Both fixed in [#309](https://github.com/Vanaheimr/Hermod/pull/309).
A fifteenth round
tested the header fields the server writes into a message - Authentication-Results, and
the Received field of an SMTPUTF8 transaction - 9 tests, 5 findings. The heaviest: an
Authentication-Results field with the server's own authserv-id, written into the message
by its sender, was kept, so a sender wrote "dmarc=pass" for the reader's filters itself
([S-43](FINDINGS.md#s-43)); and the SPF result named the local-part of the reverse-path,
which SPF did not authenticate ([S-45](FINDINGS.md#s-45)). All 5 fixed in
[#308](https://github.com/Vanaheimr/Hermod/pull/308).
A fourteenth round
tested REQUIRETLS (RFC 8689) beyond the option itself - which MX hosts a message that
requires TLS may go to, what follows when one cannot take it, the bounces of such a
message, "TLS-Required: No", and the option as the submission client gives it - 18 tests,
8 findings. The heaviest: a REQUIRETLS message went to an MX host that neither DNSSEC nor
an MTA-STS policy vouched for, so whoever forged the MX record got it
([O-23](FINDINGS.md#o-23)); an MX host without REQUIRETLS bounced the message though the
next one offered it ([O-24](FINDINGS.md#o-24)); the bounce of a REQUIRETLS message
returned its body ([D-14](FINDINGS.md#d-14)); and the submission client gave a REQUIRETLS
message to a server without REQUIRETLS, and left the option out
([C-19](FINDINGS.md#c-19)). All 8 fixed in
[#304](https://github.com/Vanaheimr/Hermod/pull/304) and
[#305](https://github.com/Vanaheimr/Hermod/pull/305).
A thirteenth round
tested the edges of a session - what a server says when it is stopped, a parameter that
may be given once given twice, a next hop that refuses the session at the first of its MX
hosts or at one of its addresses - 15 tests, 4 findings. The heaviest: a 554 or 521
greeting of the first MX host bounced the message, and the other MX hosts of the domain
were never tried ([O-21](FINDINGS.md#o-21)); a multihomed next hop whose first address
refused the session was given up on, its other addresses never tried
([O-22](FINDINGS.md#o-22)); and a server that was stopped closed every session without
the 421 RFC 5321 §3.8 asks for ([S-41](FINDINGS.md#s-41)). All 4 fixed in
[#301](https://github.com/Vanaheimr/Hermod/pull/301) and
[#302](https://github.com/Vanaheimr/Hermod/pull/302).
A twelfth round
tested SMTP AUTH beyond its dialogue - how long a SASL response may be, the base64 it is
written in, how an exchange ends, a user store that cannot be asked, the AUTH parameter
the relay owes a smart host it signed in to, the initial response and the challenges of
the two clients - 20 tests, 8 findings. The heaviest: the relay signed in to its smart
host and left AUTH=<> out of MAIL FROM, so the smart host took every relayed message for
one its account submitted ([O-19](FINDINGS.md#o-19)); a user store that could not be
asked was 535, and every client was told its password is wrong
([S-40](FINDINGS.md#s-40)); the longest PLAIN response RFC 4616 has the server take was
"500 Line too long" ([S-37](FINDINGS.md#s-37)); and a line too long in an AUTH exchange
left it open, so the next command was taken for a SASL response
([S-39](FINDINGS.md#s-39)). All 8 fixed in
[#297](https://github.com/Vanaheimr/Hermod/pull/297) and
[#298](https://github.com/Vanaheimr/Hermod/pull/298).
An eleventh round
tested how the two clients read a reply code, and internationalized domain names wherever
Hermod meets one - the DNS lookups of the relay, of SPF, DKIM and DMARC, the local domains
of the server, the names the server and the clients give themselves - 38 tests, 11
findings. The heaviest: a 252 to MAIL - a positive reply, to be read by its first digit -
left the relay's transaction, and the message was reported delivered unsent
([O-15](FINDINGS.md#o-15)); an envelope sender in U-labels had its SPF record looked up in
U-labels, so a domain's "-all" was "none" ([V-23](FINDINGS.md#v-23)); the DMARC policy of
an author domain in U-labels was never found, and its organizational domain's applied
instead ([V-25](FINDINGS.md#v-25)); mail to a domain in U-labels was never delivered, its
MX lookup failing for five days ([O-17](FINDINGS.md#o-17)); and mail for the server's own
domain, written in the other form, was refused as relaying ([S-35](FINDINGS.md#s-35)). All
11 fixed in [#293](https://github.com/Vanaheimr/Hermod/pull/293) to
[#295](https://github.com/Vanaheimr/Hermod/pull/295).
A tenth round tested
what RFC 5321 asks of a server beyond its commands, and of a client beyond its dialogue -
the trace fields and final delivery, loop detection, the paths of MAIL and RCPT as the
grammar has them, HELP, EXPN and VRFY, the timeouts of the clients, SMTPUTF8 in ORCPT and
in bounces - 31 tests, 10 findings, and O-14 seen on the way. The heaviest: nothing
detected a loop, a message that had been through 150 hops was delivered and relayed on
([S-28](FINDINGS.md#s-28)); a delivered message got no Return-Path, so one the client
wrote into it was the only one the mailbox saw ([S-29](FINDINGS.md#s-29)); the EHLO
argument went into the Received field unchecked, and a client wrote the TCP-info it liked
in front of the true one ([S-30](FINDINGS.md#s-30)); the relay waited 60 seconds for the
reply to the end of data, not the 10 minutes of §4.5.3.2.6, and a slow next hop got the
message again ([O-13](FINDINGS.md#o-13)); and the ORCPT the relay wrote was no xtext, so a
recipient with a "+" was refused by a next hop that checks it - Postfix does - and the
message bounced ([O-14](FINDINGS.md#o-14)). All 11 fixed in
[#287](https://github.com/Vanaheimr/Hermod/pull/287) to
[#290](https://github.com/Vanaheimr/Hermod/pull/290).
A ninth round tested
when a DMARC policy is applied at all and SASL in its details - 33 tests, 15 findings. The
heaviest: a temporary error of SPF, with no signature passing, failed DMARC and applied
p=reject ([V-18](FINDINGS.md#v-18)); the SCRAM server-final-message travelled in the 235
reply, which SMTP has no room for ([S-20](FINDINGS.md#s-20)), and Hermod's client took a
235 without it as success - a server that never proved it knows the password got the
message ([C-12](FINDINGS.md#c-12)); the TLS handshake never asked for a client
certificate, so SASL EXTERNAL never worked ([S-27](FINDINGS.md#s-27)). All 15 fixed in
[#282](https://github.com/Vanaheimr/Hermod/pull/282),
[#284](https://github.com/Vanaheimr/Hermod/pull/284) and
[#285](https://github.com/Vanaheimr/Hermod/pull/285). An eighth round
tested what of SPF, DKIM and the way to the next hop the earlier rounds took for granted -
59 tests, 19 findings. The heaviest: a DNS error - a SERVFAIL, a timeout - turned an SPF
check into `none`, or into `fail` under `-all`, never `temperror` ([V-5](FINDINGS.md#v-5));
a DKIM signature that did not sign From verified, and DMARC passed on it whatever From was
put in ([V-13](FINDINGS.md#v-13)); signatures with RSA keys of 512 bits verified
([V-14](FINDINGS.md#v-14)); and a temporary error of the MX lookup sent the message to the
domain's own address ([O-9](FINDINGS.md#o-9)). All 19 fixed in
[#277](https://github.com/Vanaheimr/Hermod/pull/277),
[#279](https://github.com/Vanaheimr/Hermod/pull/279),
[#280](https://github.com/Vanaheimr/Hermod/pull/280) and
[#281](https://github.com/Vanaheimr/Hermod/pull/281). The older
`EMail.Parse` read a Content-Type with case, against RFC 2045 §5.1: a `Multipart/Signed`
whose signature was valid was reported as unsigned, a `Multipart/Encrypted` was not
decrypted ([E-14](FINDINGS.md#e-14)); white space and comments in it broke the boundary
([E-15](FINDINGS.md#e-15)); and the text `boundary=`, not the type, made a body a multipart
([E-16](FINDINGS.md#e-16)). All three fixed in
[#276](https://github.com/Vanaheimr/Hermod/pull/276). A seventh round tested what of Hermod's mail code no round had touched, none of
it changed since - MIME and the message format as Hermod builds and reads mail (RFC 2045
to 2047, 2231, 5322), the reports that arrive (DSN, DMARC, TLS-RPT), read receipts (RFC
8098), PGP/MIME (RFC 3156) and the Public Suffix List under DMARC - with 380 tests, the
MIME read back by the suite's own grammar and the signatures checked with BouncyCastle
directly. Six of its 36 findings were high: a comment after the address named the
mailbox, so `From: mallory@evil.example (<ceo@company.example>)` was ceo@company.example
to an application and to the DKIM signer, while DMARC checked evil.example
([E-1](FINDINGS.md#e-1)); a gzipped TLS report of 175 KiB was inflated to 128 MiB before
the reply to DATA, by anyone ([I-1](FINDINGS.md#i-1)); nested XML in a DMARC report ended
the process ([I-2](FINDINGS.md#i-2)); read receipts went automatically to any address a
message named ([K-1](FINDINGS.md#k-1)), and a header folded onto many lines held the
session for a time that grew with their square ([K-2](FINDINGS.md#k-2)); decryption
ignored the integrity check, the EFAIL weakness ([G-1](FINDINGS.md#g-1)). All 36 fixed in
[#269](https://github.com/Vanaheimr/Hermod/pull/269) to
[#274](https://github.com/Vanaheimr/Hermod/pull/274). The Public
Suffix List passes all 78 of its official test vectors. A sixth round tested the parts of Hermod's
SMTP no round had tested - ARC (RFC 8617), the DMARC reports (RFC 7489 §7), TLS
reporting (RFC 8460), MT-PRIORITY (RFC 6710), the connection and recipient limits - with
78 tests, the ARC chains sealed and Hermod's seals validated by the suite's own code.
The heaviest of its 26 findings: an ARC instance number of 2147483647 in one header line
kept the validator counting forever, on every message from a client that did not sign
in, and there was no limit of 50 sets ([A-1](FINDINGS.md#a-1)). Also: rsa-sha1 verified,
and a signature whose b= came first never did, in DKIM and ARC alike
([V-3](FINDINGS.md#v-3), [V-4](FINDINGS.md#v-4)); the aggregate XML lacked elements
Appendix C requires, and size limits of report URIs were ignored
([R-1](FINDINGS.md#r-1), [R-2](FINDINGS.md#r-2)); MTA-STS testing mode reported failed
sessions as successes ([T-3](FINDINGS.md#t-3)); a client nobody vouched for raised its
own priority ([Q-3](FINDINGS.md#q-3)); 100 recipients per session, not per message
([L-1](FINDINGS.md#l-1)). All 26 fixed in
[#260](https://github.com/Vanaheimr/Hermod/pull/260) to
[#264](https://github.com/Vanaheimr/Hermod/pull/264). A fifth round tested what Hermod's SMTP gained between `bbbf88b6` and
`4b8be28a` - SPF, DKIM and DMARC on inbound mail, DNS blocklists, recipient checks,
the AUTH configuration, submission to the application (RFC 6409), outbound mail to
public addresses only, smart host credentials, DKIM signing with RSA and Ed25519, the
file queue after a crash, the certificate chain - with 72 tests, DKIM signed and
verified by the suite's own code. Three findings: a DKIM key record without its
optional `v=DKIM1` was not found, so the signature failed ([V-1](FINDINGS.md#v-1));
the Authentication-Results of a bounce said `smtp.mailfrom=<>` instead of the HELO
identity SPF checked ([V-2](FINDINGS.md#v-2)); `PublicAddressesOnly` took the IPv4
documentation ranges for public ([P-1](FINDINGS.md#p-1)). All three fixed in
[#257](https://github.com/Vanaheimr/Hermod/pull/257) to
[#259](https://github.com/Vanaheimr/Hermod/pull/259). A fourth round
tested what the relay owes beyond delivery: the reports to the sender (DSN, D-1 to
D-12), MTA-STS (M-1 to M-6) and DANE (N-1 to N-5) - 23 findings, among them bounces
with CR CR LF line ends and one Message-ID for all, a message lost without a bounce
because it mentioned "multipart/report", an MTA-STS wildcard matching any depth,
DANE-TA accepting a certificate for any name, and DANE turned off by a stripped or
failed TLSA lookup. All fixed in [#134](https://github.com/Vanaheimr/Hermod/pull/134),
[#135](https://github.com/Vanaheimr/Hermod/pull/135),
[#136](https://github.com/Vanaheimr/Hermod/pull/136),
[#144](https://github.com/Vanaheimr/Hermod/pull/144) and [#149](https://github.com/Vanaheimr/Hermod/pull/149) - the last after three DNS fixes a
live probe called for (#139 to #141). A third round tested `SMTPOutboundClient`, the relay side - against a
scripted next hop and against Postfix in both directions - and found eight findings
(O-1 to O-8), with partial delivery in the submission client (C-11) all fixed in
[#130](https://github.com/Vanaheimr/Hermod/pull/130) and [#131](https://github.com/Vanaheimr/Hermod/pull/131). A second round
made five more findings (S-18, S-19, C-8 to C-10) from the observations the first left
without a test - all five fixed too ([#124](https://github.com/Vanaheimr/Hermod/pull/124)
to [#127](https://github.com/Vanaheimr/Hermod/pull/127)). The first run, against Hermod `8af03484`,
found 24 findings with 52 failing tests; all 24
are fixed in Hermod since ([Vanaheimr/Hermod#95](https://github.com/Vanaheimr/Hermod/pull/95)
to [#123](https://github.com/Vanaheimr/Hermod/pull/123)), each with regression tests
of its own in `HermodTests`, and [FINDINGS.md](FINDINGS.md) keeps RFC quote, cause
and fix for every one. Those that mattered beyond conformance:
[SMTP smuggling](FINDINGS.md#s-1) (S-1), [BDAT chunks executed as commands](FINDINGS.md#s-2) (S-2),
a [STARTTLS downgrade in the submission client](FINDINGS.md#c-1) (C-1), the client
[sending bare LFs](FINDINGS.md#c-5) - the smuggling primitive from the other side (C-5),
[AUTH inside a transaction](FINDINGS.md#s-15) (S-15) and
[`RequireStartTls` leaving AUTH in cleartext](FINDINGS.md#s-13) (S-13). A new finding
gets a test tagged `KnownIssue`, which keeps the merge gate green while it is red.

## Layout

```
src/SMTPConformance.Core/          shared infrastructure, no tests
  RawSmtp/SmtpWire.cs              byte-exact line reader: LF-split, reports bare LF / bare CR
  RawSmtp/RawSmtpClient.cs         independent SMTP client (replies parsed without Hermod)
  RawSmtp/SmtpReply.cs             RFC 5321 §4.2 reply grammar, RFC 3463 enhanced codes
  Scripted/ScriptedSmtpServer.cs   loopback server running a script per connection
  Scripted/SmtpServerScript.cs     configurable well-behaved server dialogue (client tests)
  Scripted/ScriptedDnsServer.cs    loopback name server (UDP) with TXT and CNAME records
  Fixtures/HermodSmtpServerFixture real SMTPServer on port 0 (asks where it landed), in-memory
                                   storage/queue/users, stub DNS, self-signed cert
  Wsl.cs, TestEnvironment.cs       WSL / native-Linux bridge and capability gating

conformance/                       hermetic: no network, no external tools
  SMTPConformance.Server.Tests     RFC 5321 core, 2920, 1870, 3030, 6152, 6531, 2034, 3461, smuggling,
                                   reports that arrive, RFC 8098 MDN
  SMTPConformance.Tls.Tests        RFC 3207 STARTTLS, RFC 8314 implicit TLS, RFC 8689 REQUIRETLS
  SMTPConformance.Auth.Tests       RFC 4954, 4616, LOGIN, RFC 5802/7677 SCRAM (own oracle), RFC 6409
  SMTPConformance.Client.Tests     SMTPSubmissionClient against scripted servers
  SMTPConformance.MessageFormat.Tests  RFC 5322 App. A addresses, RFC 6376 §3.4.5 DKIM, RFC 7208 §7.4 SPF macros,
                                   MIME (RFC 2045-2047, 2231, 5322), RFC 3156 PGP/MIME, Public Suffix List

interop/                           category WSL: real tools, WSL on Windows, native on Linux
  SMTPInterop.LinuxTools.Tests     swaks, CPython smtplib, openssl s_client, Postfix, GnuPG, the OpenSPF test suite
```

## Running

Clone with submodules, then build and run the hermetic gate (what CI runs):

```bash
git clone --recurse-submodules https://github.com/Vanaheimr/SMTPConformanceTests.git
```

```bash
dotnet test SMTPConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Docker&TestCategory!=KnownIssue"
```

The open findings — every one of these is expected to fail:

```bash
dotnet test SMTPConformanceTests.slnx --filter "TestCategory=KnownIssue"
```

The interop lane needs the tools inside WSL (Debian 13 here) or on the Linux host:

```bash
wsl -u root apt-get install -y swaks libnet-ssleay-perl libio-socket-ssl-perl libauthen-sasl-perl openssl python3 python3-yaml python3-spf gnupg postfix curl msmtp s-nail neomutt python3-aiosmtpd
```

```bash
dotnet test SMTPConformanceTests.slnx --filter "TestCategory=WSL"
```

Install postfix with "No configuration" (or preseed
`postfix postfix/main_mailer_type select No configuration`): only `smtp-sink` is
used, no mail system is set up. Under WSL's NAT networking the tools reach the
server through the Windows host address; if the Windows firewall blocks that,
the tests skip with a message saying so rather than fail.

### Categories

| Category | Meaning | In CI gate |
|---|---|---|
| *(none)* | hermetic conformance test | yes |
| `KnownIssue` | asserts an RFC requirement Hermod currently violates — see FINDINGS.md | no (nightly report) |
| `WSL` | drives a Linux tool | no (nightly, native in `debian:13`) |
| `Online` / `Docker` | reserved | no |

Each `KnownIssue` test also carries `[Property("Finding", "S-…")]`.

## How the tests see the wire

Every server-side test talks to Hermod through `RawSmtpClient`, which shares no
code with Hermod: it writes exactly the bytes asked for and parses replies with
its own RFC 5321 grammar, recording violations (bare LF, wrong separators, code
mismatch across lines) instead of throwing. Its line reader splits on LF only
and reports whether a CR preceded it — a `StreamReader` would accept CR, LF and
CRLF alike, which is precisely the ambiguity smuggling exploits, and a test peer
built on one could neither produce nor notice it.

The client-side tests run `SMTPSubmissionClient` against `ScriptedSmtpServer`,
whose default dialogue is strict where RFC 5321 is (end of data is
`CRLF.CRLF` and nothing else) and configurable where real servers differ
(no EHLO, no 8BITMIME, 454 to STARTTLS, lower-case keywords, …).

Independent oracles in the suite: the SCRAM-SHA-256 client in
`SMTPConformance.Auth.Tests` (pinned to the RFC 7677 §3 example before it is
trusted), the RFC 5322 Appendix A, RFC 6376 §3.4.5 and RFC 7208 §7.4 example
vectors, and the four Linux tools.

## Coverage

| Specification | Tests | Failing | Open findings |
|---|---:|---:|---|
| RFC 5321 SMTP — greeting, EHLO/HELO, command syntax, state machine, DATA, transparency, trace, relay, postmaster | 55 | 0 | ~~S-6~~, ~~S-8~~, ~~S-9~~, ~~S-10~~, ~~S-18~~, ~~S-19~~ fixed |
| RFC 5321 §2.3.8 line terminators / SMTP smuggling | 9 | 0 | ~~S-1~~ fixed |
| RFC 2920 PIPELINING | 4 | 0 | — |
| RFC 1870 SIZE | 5 | 0 | ~~S-6~~, ~~S-7~~ fixed |
| RFC 3030 CHUNKING / BDAT | 8 | 0 | ~~S-2~~, ~~S-3~~ fixed |
| RFC 6152 8BITMIME, RFC 6531 SMTPUTF8 | 6 | 0 | ~~S-6~~, ~~S-11~~, ~~S-12~~ fixed |
| RFC 2034 / 3463 enhanced status codes | 16 | 0 | ~~S-4~~, ~~S-5~~ fixed |
| RFC 3461 DSN parameters | 5 | 0 | ~~S-6~~ fixed |
| RFC 3207 STARTTLS, RFC 8314 implicit TLS, RFC 8689 REQUIRETLS, RFC 8446 §4.4.2 certificate chain | 24 | 0 | ~~S-8~~, ~~S-13~~, ~~S-14~~ fixed |
| RFC 4954 AUTH, RFC 4616 PLAIN, LOGIN, RFC 5802/7677 SCRAM, RFC 6409 submission, RFC 3461 relay | 33 | 0 | ~~S-5~~, ~~S-14~~, ~~S-15~~, ~~S-16~~, ~~S-17~~ fixed |
| RFC 5802 SCRAM in detail (RFC 4422 §3, the GS2 header, c=, a=, saslname, m=, SASLprep), RFC 4422 Appendix A EXTERNAL | 14 | 0 | ~~S-20~~ to ~~S-27~~ fixed |
| Submission client (RFC 5321, 1870, 2920, 3030, 3207, 4954, 6152, 5802) | 35 | 0 | ~~C-1~~ to ~~C-13~~ fixed |
| Outbound client (RFC 5321, 3461, 6152, 6531, 8689) | 22 | 0 | ~~O-1~~ to ~~O-8~~ fixed |
| RFC 5321 §5.1 the next hop: the MX lookup, the order of the MX hosts, the relay among them | 9 | 0 | ~~O-9~~ to ~~O-12~~ fixed |
| Relay reports (RFC 3461, 3464, 6522) | 25 | 0 | ~~D-1~~ to ~~D-12~~ fixed |
| MTA-STS (RFC 8461), DANE (RFC 7672) | 41 | 0 | ~~M-1~~ to ~~M-6~~, ~~N-1~~ to ~~N-5~~ fixed |
| Inbound RFC 7208 SPF, RFC 6376 DKIM, RFC 8301, RFC 7489 DMARC, RFC 8601 Authentication-Results; RFC 5782 DNS blocklists | 16 | 0 | ~~V-1~~ to ~~V-4~~, ~~R-7~~ fixed |
| RFC 7208 §4 to §6 SPF evaluation: DNS errors, the record set, syntax, modifiers, ptr, limits | 27 | 0 | ~~V-5~~ to ~~V-12~~ fixed |
| RFC 6376 §6.1, RFC 8301 §3.2 DKIM verification: required tags, From, i=, key size, key record | 18 | 0 | ~~V-13~~ to ~~V-17~~ fixed |
| RFC 7489 §6.6.2, §6.6.3 DMARC policy discovery: temporary errors, the record set, the version, p= and sp= | 15 | 0 | ~~V-18~~ to ~~V-22~~ fixed |
| RFC 8617 ARC: validation on inbound mail, the sealer | 17 | 0 | ~~A-1~~ to ~~A-5~~, ~~V-3~~, ~~V-4~~ fixed |
| RFC 7489 §7 DMARC aggregate and failure reports, RFC 6591 | 15 | 0 | ~~R-1~~ to ~~R-6~~ fixed |
| RFC 8460 TLS reporting | 12 | 0 | ~~T-1~~ to ~~T-4~~ fixed |
| RFC 6710 MT-PRIORITY | 18 | 0 | ~~Q-1~~ to ~~Q-4~~ fixed |
| RFC 5321 §3.1, §3.8, §4.5.3.1.8 connection and recipient limits | 6 | 0 | ~~L-1~~ to ~~L-4~~ fixed |
| RFC 5321 §3.3, §4.5.1, §6.1 recipient checks and storage failures; RFC 6409 submission to the application | 12 | 0 | — |
| Outbound: RFC 6890 public addresses only, smart host credentials, DKIM signing and keys (RFC 6376, RFC 8463, RFC 8301) | 31 | 0 | ~~P-1~~ to ~~P-3~~ fixed |
| RFC 5321 §6.1 the file queue after a crash | 5 | 0 | — |
| RFC 5322 addresses, RFC 6376 DKIM canonicalization, the suite's DKIM signer/verifier and ARC sealer/validator, RFC 7208 SPF macros | 44 | 0 | — |
| RFC 2045, 2046, 2047, 2231, 5322, 2919: MIME and the message format, built and read | 141 | 0 | ~~E-1~~ to ~~E-16~~ fixed |
| Reports that arrive: RFC 3464 DSN, RFC 7489 Appendix C, RFC 8460; hostile input | 51 | 0 | ~~I-1~~ to ~~I-7~~ fixed |
| RFC 8098 message disposition notifications | 41 | 0 | ~~K-1~~ to ~~K-10~~ fixed |
| RFC 3156 PGP/MIME, RFC 9580 | 64 | 0 | ~~G-1~~ to ~~G-6~~, ~~E-14~~ fixed |
| Public Suffix List (its 78 test vectors), RFC 7489 §3.2 Organizational Domain | 99 | 0 | — |
| RFC 5321 §4.4 trace fields and final delivery: Return-Path, Received; §6.3 loop detection | 12 | 0 | ~~S-28~~ to ~~S-30~~ fixed |
| RFC 5321 §4.1.2 paths: source routes, quoted local parts; RFC 6533 §3 the UTF-8 address type in ORCPT | 11 | 0 | ~~S-31~~, ~~S-32~~, ~~S-34~~ fixed |
| RFC 5321 §3.5, §4.1.1.6 to §4.1.1.8, §4.2.4, §7.3 HELP, EXPN and VRFY | 4 | 0 | ~~S-33~~ fixed |
| RFC 5321 §4.5.3.2 the timeouts of the relay and of the submission client | 2 | 0 | ~~O-13~~, ~~C-14~~ fixed |
| RFC 6533 §4, RFC 6532 §3.7 the bounce of an SMTPUTF8 message | 2 | 0 | ~~D-13~~ fixed |
| RFC 3461 §4.2, §5.2.1 the ORCPT the relay writes | 4 | 0 | ~~O-14~~ fixed |
| RFC 5321 §4.2.1 reply codes by their first digit, §4.5.3.1.10 552 to RCPT - relay and submission client | 20 | 0 | ~~O-15~~, ~~O-16~~, ~~C-15~~ fixed |
| RFC 6531 §3.2, §3.7 internationalized domain names: the relay's lookups, local domains, EHLO and the greeting | 9 | 0 | ~~O-17~~, ~~O-18~~, ~~S-35~~, ~~S-36~~, ~~C-16~~ fixed |
| RFC 8616 SPF, DKIM and DMARC of internationalized domains | 9 | 0 | ~~V-23~~ to ~~V-25~~ fixed |
| Interop: swaks, smtplib, openssl s_client, smtp-sink, Postfix; GnuPG, and the test suite of OpenSPF | 57 | 0 | ~~S-11~~, ~~C-2~~, ~~C-4~~, ~~O-3~~, ~~O-14~~, ~~[V-54](FINDINGS.md#v-54)~~ fixed |
| RFC 4954 §4 to §6 SMTP AUTH in detail: the length of a response (RFC 4616 §2), base64, the end of an exchange, temporary failures, AUTH=<> to a smart host, the clients' initial response and challenges | 20 | 0 | ~~S-37~~ to ~~S-40~~, ~~O-19~~, ~~O-20~~, ~~C-17~~, ~~C-18~~ fixed |
| RFC 5321 §3.8 a server that shuts down, §3.1, §5.1, RFC 7504 §3 a next hop that refuses the session; RFC 3461 §4.5, RFC 1870 §6 parameters given twice | 15 | 0 | ~~S-41~~, ~~S-42~~, ~~O-21~~, ~~O-22~~ fixed |
| RFC 8689 REQUIRETLS: the MX hosts a message that requires TLS goes to, 5.7.30 and 5.7.10, its bounces, "TLS-Required: No", the submission client | 18 | 0 | ~~O-23~~ to ~~O-27~~, ~~D-14~~, ~~D-15~~, ~~C-19~~ fixed |
| RFC 8601 §2.7.2, §5 Authentication-Results; RFC 6531 §3.7.3 the Received field of an SMTPUTF8 transaction | 9 | 0 | ~~S-43~~ to ~~S-47~~ fixed |
| RFC 6531 §3.2, §3.4, §3.5 SMTPUTF8 in the submission client | 7 | 0 | ~~C-20~~, ~~C-21~~ fixed |
| RFC 3461 §4, §4.1, §4.3, §4.4 the DSN parameters the submission client and the relay give for an application | 15 | 0 | ~~C-22~~ to ~~C-24~~ fixed |
| RFC 5322 §2.2, §3.6, §3.6.4, RFC 5321 §4.4 the server's default mail store | 10 | 0 | ~~S-48~~ to ~~S-50~~ fixed |
| RFC 7489 §6.2, §6.4, RFC 8460 §3, RFC 6068 §2 the report URIs; RFC 6591 §4, RFC 5965 §3.5 the fields of the DMARC failure report | 17 | 0 | ~~R-8~~ to ~~R-12~~, ~~T-5~~, ~~T-6~~ fixed |
| RFC 2045 §7, RFC 2392 Content-ID and cid:; RFC 2387 multipart/related; RFC 2183 Content-Disposition - written and read | 15 | 0 | ~~E-17~~ to ~~E-21~~ fixed |
| RFC 5322 §3.6.5 the subject of a reply; RFC 2369 §2, §3.4 List-Post, read and written; RFC 6068 §2 its mailto URL | 18 | 0 | ~~E-22~~ to ~~E-25~~ fixed |
| RFC 2046 §4.1.4, §5.2.4 a text and a message of an unknown subtype; §5.2.1, RFC 6532 §3.7 message/rfc822 and message/global; RFC 2045 §2.7 to §2.9, §6.2 7bit, 8bit, binary | 18 | 0 | ~~E-26~~ to ~~E-29~~ fixed |
| RFC 5321 §4.5.4.1 the sending strategy: the delay before a destination that failed is tried again, the retry interval, the parameters of the retry algorithm, one copy for one domain (§2.4, RFC 5890 §2.3.2.1) | 12 | 0 | ~~O-28~~ to ~~O-31~~ fixed |
| RFC 3030 §3 BINARYMIME, RFC 6152 §3, RFC 2045 §2.7 to §2.9: binary data - a line of more than 998 octets, a NUL - from the submission client and the relay | 14 | 0 | ~~C-25~~, ~~C-26~~, ~~O-32~~, ~~O-33~~ fixed |
| RFC 6650 §6, RFC 3834 §5.2, RFC 8098 §2.1: the reports sent in answer to a message - none to an ARF report, the Auto-Submitted of a failure report, the MDNs for a recipient named twice | 9 | 0 | ~~R-13~~, ~~R-14~~, ~~K-11~~ fixed |
| RFC 3461 §6.3 (h), (i), §9.2, §9.3, RFC 5322 §2.1.1: what the relay's reports say of the next hop - the Diagnostic-Code of a multi-line reply, the Remote-MTA of a next hop known by its address | 9 | 0 | ~~D-16~~, ~~D-17~~ fixed |
| RFC 5321 §4.5.3.1, RFC 5322 §2.1.1: the sizes of a domain, a path and a reply line on the server - an EHLO name or a path longer than they allow, in the header lines of the message and the DSN, and in the reply | 7 | 0 | ~~S-51~~, ~~S-52~~ fixed |
| RFC 3030 §2 the BDAT command: its grammar, a size the server cannot read; RFC 5321 §4.1.4 the commands between two chunks - RCPT, MAIL, NOOP, RSET, EHLO | 13 | 0 | ~~S-53~~, ~~S-54~~, ~~S-55~~ fixed |
| RFC 6409 §4.2, §8, §8.3, RFC 5322 §3.6, RFC 5321 §6.4: the message the server relays or delivers as the Message Submission Agent - Date, From, Message-ID, a fully qualified envelope; nothing added to mail from another server | 9 | 0 | ~~S-56~~, ~~S-57~~, ~~S-58~~ fixed |
| RFC 6376 §3.2, §3.5, §3.6.1: the tags of a DKIM-Signature and of a key record as the verifier reads them - c= of one name, a tag named twice, the version of a key record | 13 | 0 | ~~V-26~~, ~~V-27~~, ~~V-28~~ fixed |
| RFC 6376 §2.8, §3.4.2, §3.4.4, §3.5, RFC 8617 §4.1.2: white space in DKIM and ARC - WSP and nothing else in the relaxed canonicalization, white space in bh=, the c= of an AMS and of the signer; the verifier, the signer, the ARC validator and sealer | 31 | 0 | ~~V-29~~, ~~V-30~~, ~~A-6~~, ~~P-4~~, ~~P-5~~ fixed |
| RFC 6376 §6.1.1, §6.1.2, RFC 8601 §2.7.1, RFC 7489 §6.6.2: the DKIM results temperror and permerror - a DNS error at the key, a signature that cannot be evaluated - and the DMARC policy on a temporary error | 17 | 0 | ~~V-31~~, ~~V-32~~ fixed |
| RFC 6376 §5.4, §5.4.2, RFC 8617 §4.1.2: the header fields the DKIM signer and the ARC sealer sign - From whatever the configuration names, a field named once more than it occurs, a field that occurs twice, a field the message lacks | 9 | 0 | ~~P-6~~, ~~A-7~~ fixed |
| RFC 6376 §3.5, §6.1.1: the values of the optional tags of a DKIM-Signature - t= and x=, l=, q= - as the verifier reads them | 16 | 0 | ~~V-33~~, ~~V-34~~, ~~V-35~~ fixed |
| RFC 7208 §7.1, §7.3: the macros of an SPF record as check_host() expands them - the transformers, a "/" as delimiter, the "p" macro | 15 | 0 | ~~V-36~~, ~~V-37~~, ~~V-38~~ fixed |
| RFC 8460 §4.3, §5.3, RFC 8461 §3.3: the TLS report on its way and what it says of an MTA-STS policy that could not be had - the report under the TLS policies of the next hop, sts-policy-fetch-error and sts-policy-invalid, the failure-reason-code; a policy fetch that failed | 13 | 0 | ~~T-7~~, ~~T-8~~, ~~T-9~~, ~~M-7~~ fixed |
| RFC 7672 §2.2.2, §3.2.2, §8.1: the names DANE authenticates a next hop by - the TLSA base domain of a smart host that is a CNAME, the SNI, the reference identifiers after an MX lookup that was not secure; §3.1.1 an expired certificate under DANE-EE | 10 | 0 | ~~N-6~~, ~~N-7~~ fixed |
| RFC 6698 §2.1.1, RFC 7672 §3.2.3, §2.1.2: DANE-TA as a certification path from the trust anchor - the signature, the basic constraints, the validity period; wildcards and the common name; a "bogus" MX lookup | 12 | 0 | ~~N-8~~, ~~N-9~~ fixed |
| RFC 5321 §4.1.3 address literals: the grammar on the server and in the relay; RFC 6066 §3 the SNI and RFC 9525 §6.2 the certificate of the host of one; RFC 7672 §2.2, RFC 8461 §3.4 no DANE, no MTA-STS | 28 | 0 | ~~S-59~~, ~~O-34~~, ~~O-35~~, ~~O-36~~, ~~N-10~~, ~~M-8~~ fixed |
| RFC 8461 §3.2, §3.3, §6, §10.2 MTA-STS in detail: the media type of the policy and its parameters, the refresh of a cached policy, a fetch that fails while a cached policy applies | 14 | 0 | ~~M-9~~, ~~M-10~~, ~~M-11~~, ~~T-10~~ fixed |
| RFC 5321 §2.4, §4.5.1: case - the keywords and values of the parameters, the local-part of a mailbox on the server, in the relay, its ORCPT and its bounces, in the submission client and the message builder; the postmaster | 30 | 0 | ~~C-27~~, ~~E-30~~ fixed |
| RFC 5782 §2.1, §5, §6: DNS blocklists - any A record lists the client, a TXT record alone does not; the test entries 127.0.0.2 and 127.0.0.1, a list that answers every name | 9 | 0 | ~~S-60~~, ~~S-61~~ fixed |
| RFC 7505 §3, §4.1: the null MX - no delivery and no host looked up, 556 5.1.10; the bounce of a relayed message, a bounce to a sender with a null MX; RFC 7208 §5.4 the mx mechanism | 6 | 0 | none |
| RFC 5321 §3.2, §4.1.1.1: the reply to HELO - the server named first, one line, no transaction left open; RFC 3463 §3.6, RFC 4954 §6: the code of a command line that is too long | 4 | 0 | ~~S-62~~, ~~S-63~~ fixed |
| RFC 7208 §2.3, §2.4, §4.3, §4.8: the identities SPF checks - the HELO identity beside the reverse-path, a domain of a single label, a malformed one, a target of a single label | 13 | 0 | ~~V-39~~, ~~V-40~~ fixed |
| RFC 5322 §3.2.4, §3.4.1, §4.4: the specials of a quoted-string in a local-part, an obsolete local-part and a display-name; RFC 7489 §6.6.1: the author DMARC checks | 16 | 0 | ~~E-31~~, ~~V-41~~ fixed |
| RFC 8617 §4.1.2, §4.1.3, §5.2; RFC 6376 §3.6.1, §6.1.1, §6.1.2; RFC 8301 §3.2: the signatures of an ARC set as DKIM's - the size of the key, the tags of its key record, a=, From signed | 16 | 0 | ~~A-8~~, ~~A-9~~ fixed |
| RFC 8617 §4.1.4, RFC 8616 §3: d= and s= of an ARC set in U-labels; RFC 6376 §3.5, §6.1.1: the values of t=, x=, l= and q= in the AMS and the AS | 17 | 0 | ~~A-10~~, ~~A-11~~ fixed |
| RFC 6591 §3.3, §3.2.6: the Auth-Failure type of a DKIM failure report, an SPF-DNS field for every SPF record used | 7 | 0 | ~~R-15~~, ~~R-16~~ fixed |
| RFC 5321 §4.4, §4.5.4.1, §6.1; RFC 3461 §5.2.2, RFC 3464 §2.3: a queued message stored here - its Return-Path, the give-up time when the mail store cannot take it, its DSN | 7 | 0 | ~~O-37~~, ~~O-38~~, ~~D-18~~ fixed |
| RFC 7489 §7.2, Appendix C: a dkim result for every signature in a record of the aggregate report, the reason `sampled_out` | 7 | 0 | ~~R-17~~, ~~R-18~~ fixed |
| RFC 7489 §6.3, §6.4: a tag of the DMARC record outside its syntax is the default - pct= with a sign, fo= with values it does not have | 12 | 0 | ~~V-42~~, ~~R-19~~ fixed |
| RFC 8460 §4.3.2.1, §4.1; RFC 7489 §7.2: tlsa-invalid for a secure TLSA RRset with no usable record, the full UTC day of a TLS report, the hour boundaries of an aggregate report | 8 | 0 | ~~T-11~~, ~~T-12~~, ~~R-20~~ fixed |
| RFC 3461 §5.4, §4.2, §4.4, §5.1: the command line of 1036 characters, what an ENVID or an ORCPT stands for once its xtext is decoded | 9 | 0 | ~~S-64~~, ~~S-65~~ fixed |
| RFC 8601 §2.2, §2.7.1; RFC 6376 §3.5: the receiver's Authentication-Results read with the grammar - an address literal as pvalue, a d= that is no domain-name as header.d | 16 | 0 | ~~S-66~~, ~~S-67~~ fixed |
| RFC 8617 §4.1.1, RFC 8601 §2.2: the AAR of a hop that authenticated nothing; RFC 5802 §5.1, §7: m= in a SCRAM server-first-message | 6 | 0 | ~~A-12~~, ~~C-28~~ fixed |
| RFC 5321 §4.1.2, §4.1.1.3: the mailbox of a path as the grammar has it - a local part that is a Dot-string or a Quoted-string, a domain of sub-domains | 21 | 0 | ~~S-68~~, ~~S-69~~ fixed |
| RFC 5321 §4.1.2, §2.3.8: no control character in an envelope address the clients put into MAIL and RCPT | 14 | 0 | ~~C-29~~, ~~O-39~~ fixed |
| RFC 3207 §4.2, RFC 5321 §4.1.1.1, §4.1.4: no mail transaction after the EHLO inside TLS was refused | 5 | 0 | ~~C-30~~ fixed |
| RFC 5321 §4.4, RFC 2181 §11: no reverse name that is no Domain in the TCP-info of the Received line | 7 | 0 | ~~S-70~~ fixed |
| RFC 5322 §2.2, §3.3, §4, RFC 2047, RFC 8098 §2.1: what a read receipt takes from the subject, and its date | 12 | 0 | ~~K-12~~, ~~K-13~~, ~~K-14~~ fixed |
| RFC 5322 §2.1.1, §2.2.3, §3.6, RFC 5321 §4.4, RFC 8098 §3: what `EMail.ToText` writes back of what `EMail.Parse` read, and the To: of a read receipt | 12 | 0 | ~~E-32~~, ~~E-33~~, ~~K-15~~ fixed |
| RFC 6376 §3.4.3, RFC 8617 §4.1.2, RFC 5322 §3.5: the "simple" body canonicalization of a last line that is a control character - the verifier, the signer, the ARC validator | 18 | 0 | ~~V-43~~, ~~P-7~~, ~~A-13~~ fixed |
| RFC 5234 §2.3, RFC 5322 §3.6.4, §3.6.8, RFC 8098 §2.1, §3.2.5, RFC 5321 §2.4: the names of the fields `EMail` reads, and a read receipt takes, under the Turkish and the Azerbaijani culture; when two addresses are one mailbox | 23 | 0 | ~~E-34~~, ~~E-35~~, ~~K-16~~ fixed |
| RFC 2046 §5.1.1, RFC 3461 §6.2, RFC 2919 §6, RFC 5321 §2.4: the close delimiter of a DSN after a last line of a control character; when two List-Id fields name one list; how `<` and `>` order two addresses | 24 | 0 | ~~D-19~~, ~~E-36~~, ~~E-37~~ fixed |
| RFC 6710 §4.1, §7, RFC 5321 §4.1.2, RFC 5322 §2.2: a lowered MT-PRIORITY read and written by the server, and written by the clients, under a culture whose minus sign is not the ASCII hyphen-minus | 14 | 0 | ~~Q-5~~, ~~Q-6~~ fixed |
| RFC 5802 §7, RFC 4954 §4, RFC 2231 §3, RFC 8617 §3.9, §5.2: the iteration count of SCRAM, the section numbers of RFC 2231 continuations and the instance of an ARC set with a sign, a space or a leading zero | 19 | 0 | ~~C-31~~, ~~E-38~~, ~~A-14~~ fixed |
| RFC 5322 §3.3, §4.3, RFC 3463 §2, RFC 3464 §2.1, §2.3.4, RFC 5234 Appendix B.1: a date and a next hop's status code in digits of another script | 11 | 0 | ~~E-39~~, ~~I-8~~ fixed |
| RFC 5322 §2.2, §3.6.4, RFC 2045 §7, RFC 3461 §9.2: a Content-ID with a line feed at its end; a reply text with a zero width space or a soft hyphen among the digits of its code | 11 | 0 | ~~E-40~~, ~~D-20~~ fixed |
| RFC 6710 §4.6: the priority of the reports on a message that came with MT-PRIORITY - bounces, "delayed", "relayed" and "delivered" DSNs | 8 | 0 | ~~Q-7~~ fixed |
| RFC 6710 §4.1, §4.2, §4.3, §5: the MT-PRIORITY on the MAIL command with which a message is relayed - of priority 0, lowered to 0, without one, and to a next hop without the extension | 6 | 0 | ~~Q-8~~ fixed |
| RFC 5321 §2.4, RFC 5322 §3.6.3: whom an answer goes to - mailboxes whose local-parts differ in case alone, one's own address among them, domains in another case | 7 | 0 | ~~E-41~~ fixed |
| RFC 5322 §3.2.2, §3.2.4, §3.4: parentheses inside a display name in quotes - read by `MimeMessage`, by `EMail.Parse` and into the To of a reply; comments outside the quotes | 7 | 0 | ~~E-42~~ fixed |
| RFC 7208 §4.1, §7.2, RFC 5321 §4.1.2: the "l" and "o" macros of a sender whose local-part in quotes holds an "@" - `exists`, `a`, reversed; senders without one | 7 | 0 | ~~V-44~~ fixed |
| RFC 8098 §3, RFC 5321 §4.1.2, RFC 5322 §3.6.4: the MDNs the server sends when a recipient's local-part in quotes holds an "@" - before another recipient, after one, alone; the Message-ID of each; requesters in quotes | 6 | 0 | ~~K-17~~ fixed |
| RFC 2919 §3, RFC 5322 §3.2.5: the description of a List-Id, a phrase of several words - a word in quotes among words without, two in quotes; RFC 2919's examples, a quoted-pair, parentheses in quotes | 8 | 0 | ~~E-43~~ fixed |
| RFC 4013 §2.4, §3, RFC 3454 §6, RFC 5802 §2.2: SASLprep - the examples of RFC 4013, the bidirectional check of a string with right-to-left characters and digits, punctuation, modifier letters; a SCRAM password prepared so | 17 | 0 | ~~S-71~~ fixed |
| RFC 5802 §5.1, RFC 4013 §3, RFC 4616 §2: the identity a client names - a SCRAM user name sent decomposed, with a soft hyphen, as a Roman numeral; a PLAIN message with a third NUL | 10 | 0 | ~~S-72~~, ~~S-73~~ fixed |
| draft-murchison-sasl-login §2.2, RFC 4954 §4, RFC 4422 §3: the challenges of LOGIN - the user name asked for first, then the password | 2 | 0 | ~~S-74~~ fixed |
| RFC 4422 §3, RFC 4616 §2, RFC 5802 §7: an empty response to the empty challenge of PLAIN and SCRAM-SHA-256; an empty initial response | 4 | 0 | ~~S-75~~ fixed |
| RFC 6409 §4.3, RFC 4954 §6: the MAIL of a client that has not authenticated on the submission port; of one that has | 2 | 0 | ~~S-76~~ fixed |
| RFC 4954 §4, RFC 5321 §2.3.8: a response in the AUTH exchange with a bare CR, a bare LF, an octet that is no UTF-8; an AUTH command with a bare LF | 4 | 0 | ~~S-77~~ fixed |
| RFC 4954 §5, §8: an AUTH parameter of MAIL that stands for a name without a domain, a local part and an at sign, a domain alone, CR LF; one of a mailbox, a mailbox with hexchars, a quoted local part, "<>" as hexchars | 8 | 0 | ~~S-78~~ fixed |
| RFC 1870 §3, §4, §6.1: after "SIZE 0" a declared size, a message by DATA, a message by BDAT; "SIZE 0" for a MaxMessageSize of 0 | 4 | 0 | ~~S-79~~ fixed |
| RFC 5321 §4.2.5, RFC 8098 §2.3: a store that fails for one copy of a message, after another was stored; a copy for each ORCPT | 2 | 0 | ~~S-80~~ fixed |
| RFC 5321 §3.8, §4.2.5: a relay queue that fails at the end of data - the reply, a second domain, a local copy stored before it; a copy per domain | 4 | 0 | ~~S-81~~ fixed |
| RFC 5321 §4.1.3, §4.4: an EHLO argument in brackets that is no address literal - a Snum above 255, three or five Snum, no tag, an IPv6 address outside the grammar, a tag nobody registered - and three that are | 11 | 0 | ~~S-82~~ fixed |
| RFC 6531 §3.3, RFC 5890 §2.3.2.1, RFC 5891 §5.4: a domain of MAIL or RCPT that is no U-label - fullwidth letters, an IDEOGRAPHIC or FULLWIDTH FULL STOP in a label, a SOFT HYPHEN, a capital, not in NFC - and five that are | 13 | 0 | ~~S-83~~ fixed |
| RFC 5321 §2.3.5, RFC 1035 §2.3.1, §2.3.4: a name with a label of more than 63 octets in EHLO, HELO, MAIL and RCPT, and six with labels of 63 | 12 | 0 | ~~S-84~~ fixed |
| RFC 5321 §4.1.2, §4.5.1: the postmaster in a quoted form, refused by the directory and for a client a blocklist names, and three quoted local parts that are no postmaster | 8 | 0 | ~~S-85~~ fixed |
| RFC 1123 §5.2.17, RFC 5321 §4.1.3: a domain literal of the server's own address, refused as a relay, and queued to be relayed to the server itself; two of other hosts | 6 | 0 | ~~S-86~~ fixed |
| RFC 5321 §4.5.1: the postmaster at the server's own name, the address `<Postmaster>` is stored for, refused as a relay, and queued to be relayed to the server itself; two guards | 5 | 0 | ~~S-87~~ fixed |
| RFC 6409 §8, §8.2, §8.3: a submitted message with a Date or a Message-ID of no RFC 5322 syntax, or with two, relayed as it was; two guards - valid forms kept, mail from other servers untouched | 11 | 0 | ~~S-88~~ fixed |
| RFC 6409 §4.2, §5.1: a submitted message with a To, Cc, Reply-To or Sender at a single-label domain or of no RFC 5322 syntax relayed as it was; two guards - address fields of RFC 5322 kept, mail from other servers not refused | 15 | 0 | ~~S-89~~ fixed |
| RFC 6409 §8, RFC 5322 §3.6, §3.6.2: a submitted message with two From, Sender, Reply-To, To or Cc fields, or a From of two mailboxes and no Sender, relayed as it was; three guards - a From of two mailboxes with a Sender kept, fields of any number kept, mail from other servers not refused | 9 | 0 | ~~S-90~~ fixed |
| RFC 5321 §4.4, RFC 5322 §2.2.3: a message whose first line begins with white space continued the Received line, the quarantine mark and the Message-ID the server put above it; a guard - a message that begins with a folded field delivered as it came | 6 | 0 | ~~S-91~~ fixed |
| RFC 5322 §2.1, RFC 6409 §8, RFC 7489 §6.6.1: the body of a message that begins with an empty line read as its header section - by the checks of a submission, by DKIM and DMARC; two guards - lines of a body that read like fields are none, a message that begins with an empty line delivered as it came | 6 | 0 | ~~S-92~~ fixed |
| RFC 5322 §2.2, §3.6.8, RFC 6409 §8, RFC 6532 §3: a submitted message with a line in its header section that is no header field; two guards - fields of every name RFC 5322 has go on as they are, a message from another server is not refused for such a line | 9 | 0 | ~~S-93~~ fixed |
| RFC 5321 §4.5.1: mail to the postmaster that fails SPF with "-all" or DMARC with p=reject refused; a guard - for every other mailbox it stays refused | 8 | 0 | ~~S-94~~ fixed |
| RFC 6532 §3.7, RFC 6531 §3.4, §3.5, RFC 6533 §4.2: UTF-8 in the header fields of the body parts only - the submission client, the relay and the bounce of such a message; guards - UTF-8 in the text of a part | 15 | 0 | ~~C-32, O-40, D-21~~ fixed |
| RFC 6533 §4.5, RFC 6522 §3, RFC 5321 §6.1: a report to a server without SMTPUTF8, without 8BITMIME, without BINARYMIME; guards - a server that offers them, a report in US-ASCII | 14 | 0 | ~~D-22, D-23~~ fixed |
| RFC 3464 §2.3.5, §2.3.6, RFC 3461 §9.2: a report on what the relay found out itself - an extension or TLS missing at the next hop, a host never connected to -, and on a session refused in several lines; guards - refusals of the next hop, named and transcribed | 19 | 0 | ~~D-24, D-25~~ fixed |
| RFC 5321 §6.1, RFC 3461 §5.2.2: the relay crashes, or is stopped, between two writes of what follows an attempt - a recipient refused for now, a bounce, a "relayed" or "delivered" DSN; guards - a message that stays one entry of the queue | 16 | 0 | ~~O-41, D-26~~ fixed |
| RFC 5321 §4.5.4.1: a recipient refused for now beside one that was accepted or refused for good - the retry interval, the operator's limits; guards - no other recipient, more recipients than the next hop takes in a transaction (§4.5.3.1.8) | 12 | 0 | ~~O-42, O-43~~ fixed |
| RFC 5321 §4.5.3.2: what a timer of the relay and of the submission client is for - a reply that comes in pieces, a message that takes longer than a command may; guards - pieces that come in time, a server that takes nothing more | 20 | 0 | ~~C-33, C-34, O-44~~ fixed |
| RFC 5321 §4.5.3.1.2: a message for a domain with a long name in Hermod's own queue; guards - shorter names | 4 | 0 | ~~S-95~~ fixed |
| RFC 5321 §4.5.3.2, RFC 8689 §4.2.2, RFC 7435 §4, RFC 8461 §5, RFC 8460 §4.3: a TLS handshake of the relay that does not end, or fails - the timer, "TLS-Required: No", opportunistic TLS, the TLS report; guards - a slow handshake, a message that needs TLS, a refused STARTTLS | 19 | 0 | ~~O-45, O-46, O-47, T-13~~ fixed |
| RFC 5321 §4.5.3.2.7: a client that does not go on with the TLS handshake, after STARTTLS and on the implicit-TLS port; guards - one that takes a second | 5 | 0 | ~~S-96~~ fixed |
| RFC 5321 §6.1, §4.5.4.1: the relay cannot write to its queue for a while - a message refused for now, a bounce, the retries of the others, a message that has arrived; guards - a single write, a next hop that is back | 12 | 0 | ~~O-48, O-49, O-50~~ fixed |
| RFC 5321 §6.1: an entry of the queue is changed while somebody reads it (failed on Windows only); a guard - nobody reads it | 3 | 0 | ~~S-97~~ fixed |
| RFC 8460 §3, §4.3.1, §4.4, §5.3, RFC 8461 §6: the sessions a TLS report counts - the one a report went by, a next hop without STARTTLS, an enforce policy that names no MX host -, the mx-host of a policy, the DKIM signature of the report; guards - a message that is no report, a failed handshake, the receiving-mx-hostname | 14 | 0 | ~~T-14 to T-18~~ fixed |
| RFC 7489 §7.2.1, §7.3, RFC 6591 §3.1, RFC 2045 §6.2, RFC 5965 §7.1, RFC 5322 §2.1.1: what the reported message writes into a DMARC report - a character XML has no place for in d= or s=, 8-bit header fields, a header line of more than 998 octets, a header in ISO 8859-1 -, and whether the failure report arrives; guards - XML's own markup, a U-label, a header line of 998 octets, a header in US-ASCII and in UTF-8 | 18 | 0 | ~~R-21 to R-24~~ fixed |
| RFC 5322 §2.2, §3.6.4, RFC 6531 §3.2, RFC 6376 §3.5, RFC 8616 §5, RFC 8460 §5.1: a server or relay whose own name is configured in U-labels - its bounces, DMARC reports, TLS reports and DKIM signatures name it in A-labels, and arrive at a server without SMTPUTF8; the Message-ID it adds to a submission; guards - the name configured in A-labels, the signature of an internationalized message | 38 | 0 | ~~S-98, O-51, D-27, R-25, T-19~~ fixed |
| RFC 6068 §2, RFC 8616 §6, RFC 5890 §2.3.2.4, RFC 7489 §7.1, §7.2.1, RFC 8460 §3: where a DMARC or TLS report, and an answer to a list, goes when the mailto URI names an internationalized domain - in A-labels, with the consent found under them -, and the mailboxes of rua, one or two; guards - the domain in A-labels, no consent, an address twice | 42 | 0 | ~~R-26 to R-29, T-20, E-44, E-45~~ fixed |
| Header fields written from unusual text (RFC 2047 §7, RFC 5322 §3.2.2, §3.4.1): text that looks like an encoded word, in the Subject and a display name; no folded line of white space alone; addresses whose dots are no dot-atom; guards - ordinary text, double spaces in a short line, a dot-atom | 21 | 0 | ~~[E-46](FINDINGS.md#e-46), [E-47](FINDINGS.md#e-47), [E-48](FINDINGS.md#e-48)~~ fixed |
| Comments in an address list (RFC 5322 §3.2.2): a quotation mark or a quoted-pair in one, To and From, the name in a comment; guards - a comma, an address or a comment in the comment | 14 | 0 | ~~[E-49](FINDINGS.md#e-49), [E-50](FINDINGS.md#e-50)~~ fixed |
| Answering and attaching unusual messages (RFC 5322 §3.6.4, §3.3, RFC 2045 §6.2, RFC 6532 §3.7): ids that are no msg-id, zones beyond 14 hours, the encoding a multipart names, message/global; guards - ordinary ids, zones and messages | 17 | 0 | ~~[E-51](FINDINGS.md#e-51), [E-52](FINDINGS.md#e-52), [E-53](FINDINGS.md#e-53), [E-54](FINDINGS.md#e-54)~~ fixed |
| When a read receipt is made (RFC 8098 §2.1, §2.2, §3.2.5): for a Message-ID that is no msg-id, for a read receipt, for a request with a required parameter; guards - ordinary ids, a DSN, an optional parameter | 12 | 0 | ~~[K-18](FINDINGS.md#k-18), [K-19](FINDINGS.md#k-19), [K-20](FINDINGS.md#k-20)~~ fixed |
| The header and the parts of a read receipt (RFC 5322 §3.4, RFC 2045 §6.2, RFC 6533 §5): the name of the reader, the encoding the parts name, message/global-disposition-notification and message/global-headers; guards - a plain name, a receipt in US-ASCII | 12 | 0 | ~~[K-21](FINDINGS.md#k-21), [K-22](FINDINGS.md#k-22), [K-23](FINDINGS.md#k-23)~~ fixed |
| What EMail reads, and its Content-Description (RFC 6854 §2.1, RFC 2046 §5.1.1, §5.1.2, §5.1.5, RFC 2045 §8): a From without a mailbox, a multipart without its end and after it, a digest, a description that is not US-ASCII; guards - the same as they should be | 16 | 0 | ~~[E-55](FINDINGS.md#e-55), [E-56](FINDINGS.md#e-56), [E-57](FINDINGS.md#e-57), [E-58](FINDINGS.md#e-58), [E-59](FINDINGS.md#e-59)~~ fixed |
| What MimeMessage gives to show and to save (RFC 2049 §2, RFC 2046 §5.1.3, RFC 2183 §2.3): every text of a multipart/mixed, the file name of an attachment without its directories; guards - one text, the versions of one text, a second text with a file name, ordinary file names | 16 | 0 | ~~[E-60](FINDINGS.md#e-60), [E-61](FINDINGS.md#e-61)~~ fixed |
| An EMail read and written back (RFC 1847 §2.1, RFC 5322 §2.1, §3.6.3, §3.6.6): the parts as they were, signatures and all; a line that is no header field; Bcc and Resent-Bcc left out; guards - plain parts, nested ones, a message without such a line, the other Resent- fields | 14 | 0 | ~~[E-62](FINDINGS.md#e-62), [E-63](FINDINGS.md#e-63), [E-64](FINDINGS.md#e-64)~~ fixed |
| What the e-mail builder writes (RFC 5322 §2.1.1, §2.2, §3.6, §3.6.4, RFC 2045 §6.2, RFC 2046 §5.2.1, RFC 8098 §3.2.1): a field in any case once, a date, values in US-ASCII and in their field, folded; msg-ids; the transfer encoding of a multipart and of an attached message; the Reporting-UA; guards - ordinary values, a file in base64, 7-bit parts | 36 | 0 | ~~[E-65](FINDINGS.md#e-65), [E-66](FINDINGS.md#e-66), [E-67](FINDINGS.md#e-67), [E-68](FINDINGS.md#e-68), [E-69](FINDINGS.md#e-69), [E-70](FINDINGS.md#e-70), [K-24](FINDINGS.md#k-24)~~ fixed |
| Incoming TLS reports: who signed them, and their form (RFC 8460 §3, §4.4, RFC 2045 §1, RFC 2231 §3): none, or one of another domain, broken, without a key, with l= - ignored; mx-host as one string; comments and sections in the MIME fields; guards - keys for s=tlsrpt, for email, for any, a signature of the organization, mx-host as an array | 14 | 0 | ~~[I-9](FINDINGS.md#i-9), [I-10](FINDINGS.md#i-10), [I-11](FINDINGS.md#i-11)~~ fixed |
| OpenPGP keys and packets (RFC 9580 §5.1, §5.2.1, §5.2.3, §5.4, §5.8, §10.4, RFC 3156 §3, RFC 2049 §2): signatures of revoked and expired keys, and of keys for encryption, expired signatures; the key to sign with and to encrypt to; several signatures, markers, a passphrase beside the key; transfer encodings; guards - keys not yet expired, superseded or expired since, revoked by somebody else | 37 | 0 | ~~[G-7](FINDINGS.md#g-7), [G-8](FINDINGS.md#g-8), [G-9](FINDINGS.md#g-9), [G-10](FINDINGS.md#g-10)~~ fixed |
| ARC: how a set is read, and what the sealer writes (RFC 8617 §3.9, §4.1.1 to §4.1.3, RFC 8601 §2.2, RFC 6376 §3.2, §3.5, RFC 8301 §3.2): several results of a method in an AAR, comments around the instance, the case of tags; A-labels, short keys, the header fields of the AMS; guards - an AAR changed after sealing, folding, unknown tags, a key of 1024 bits | 25 | 0 | ~~[A-15](FINDINGS.md#a-15), [A-16](FINDINGS.md#a-16), [A-17](FINDINGS.md#a-17), [A-18](FINDINGS.md#a-18), [A-19](FINDINGS.md#a-19), [A-20](FINDINGS.md#a-20), [A-21](FINDINGS.md#a-21)~~ fixed |
| TLSA records beside each other, and malformed ones (RFC 7671 §8, §9, RFC 7672 §2.2, §5, RFC 6698 §4.1): the strongest digest of a usage and selector, association data of a wrong length or that is no certificate; guards - Full(0), other usages and selectors, two records of one digest, TLS still required | 17 | 0 | ~~[N-11](FINDINGS.md#n-11), [N-12](FINDINGS.md#n-12)~~ fixed |
| OpenPGP algorithms, keys and preferences (RFC 9580 §5.2.1.8, §5.2.3.7, §5.2.3.24, §9.3, §9.5, §12.2 to §12.6): broken hashes, weak keys, back signatures, critical subpackets and notations; ciphers and compression the recipients take; guards - SHA-2, subpackets that are not critical, AES-256 for who prefers it | 36 | 0 | ~~[G-11](FINDINGS.md#g-11), [G-12](FINDINGS.md#g-12), [G-13](FINDINGS.md#g-13), [G-14](FINDINGS.md#g-14), [G-15](FINDINGS.md#g-15)~~ fixed |
| The Message-ID EMail reads, and the Sender (RFC 5322 §3.6.2, §3.6.4, §4, App. A.6.3): comments, folding and obsolete forms around and in a msg-id, the answer that names it; a Sender identical to From; guards - ordinary ids, what MimeMessage reads, a sender who is somebody else | 25 | 0 | ~~[E-71](FINDINGS.md#e-71), [E-72](FINDINGS.md#e-72)~~ fixed |
| Comments in MIME parameters, and UTF-16 (RFC 2045 §1, §5.1, RFC 2183 §2, RFC 5322 §3.2.2, RFC 2781 §3.2, §4.3): quotation marks, semicolons and parentheses in comments beside charset, boundary and filename; byte order marks; guards - plain comments, UTF-16BE and UTF-16LE | 21 | 0 | ~~[E-73](FINDINGS.md#e-73), [E-74](FINDINGS.md#e-74)~~ fixed |
| What comes out of the encryption (RFC 3156 §3, RFC 9580 §5.1.8): 8-bit text in the charset of its part; an anonymous recipient; guards - UTF-8, a named recipient, a message to another anonymous one | 7 | 0 | ~~[G-16](FINDINGS.md#g-16), [G-17](FINDINGS.md#g-17)~~ fixed |
| The name in a certificate under an MTA-STS policy (RFC 8461 §3.3, §4.2, RFC 9525 §2, RFC 8460 §4.3.1): a common name alone, in enforce and in testing mode, and what is reported; guards - the subjectAltName, a wildcard, another name | 7 | 0 | ~~[M-12](FINDINGS.md#m-12)~~ fixed |
| The text of an address and of a list (RFC 5322 §3.2.2, §3.2.4, §3.4, §4.4, RFC 2047 §5): quoted names, comments, encoded words, obsolete forms, groups, a name read and written again; guards - plain addresses and lists, a semicolon between addresses | 26 | 0 | ~~[E-75](FINDINGS.md#e-75), [E-76](FINDINGS.md#e-76)~~ fixed |
| The importance of a message, and the Content-Type of a signed one (RFC 2156 App. E, RFC 5322 §3.2.2, RFC 1847 §2.1, §2.2): comments; protocol and micalg read and written again; guards - words without a comment, unknown ones, multipart/mixed | 10 | 0 | ~~[E-77](FINDINGS.md#e-77), [E-78](FINDINGS.md#e-78)~~ fixed |
| The address lists of the limits (RFC 5952, RFC 4291 §2.2): IPv6 addresses in capitals, with leading zeros, without "::", and IPv4-mapped ones, blocked and exempt; guards - the canonical form, IPv4, other addresses | 13 | 0 | ~~[L-5](FINDINGS.md#l-5)~~ fixed |
| Storing a message in a file (RFC 5321 §6.1): one broken off, and one looked at while it is written; guard - two messages of one Message-ID at the same moment | 3 | 0 | ~~[S-99](FINDINGS.md#s-99)~~ fixed |
| The armor of an OpenPGP object, and packets to pass over (RFC 9580 §4.3, §5.2.5, §5.14, §6.1): a CRC24 that is wrong or malformed; padding, unknown packets, critical ones, signatures that cannot be read; guards - no CRC24, such a thing behind the signature, an unknown version | 37 | 0 | ~~[G-18](FINDINGS.md#g-18), [G-19](FINDINGS.md#g-19), [G-20](FINDINGS.md#g-20)~~ fixed |
| Session keys and keys with packets that are not understood (RFC 9580 §4.3, §5.2.5, §5.14, §10.3.2.1): PKESK and SKESK packets of other versions; padding, unknown packets and signatures behind a key; guards - none of them, a PKESK of an unknown version | 9 | 0 | ~~[G-21](FINDINGS.md#g-21), [G-22](FINDINGS.md#g-22)~~ fixed |
| The TLS report on its way (RFC 8460 §3, §5.1, §5.3, §5.5): without a signature of the reporting domain, refused for now for more than a day, a contact-info in another domain; guards - signed by the domain or its organization, other messages without a signature and for days | 12 | 0 | ~~[T-21](FINDINGS.md#t-21), [T-22](FINDINGS.md#t-22), [T-23](FINDINGS.md#t-23)~~ fixed |
| RFC 9989 §3.2.13, §4.7, §4.8, §4.10, §5.3.6 DMARC: the DNS Tree Walk to the policy and to the Organizational Domain - records on the way, psd=n and psd=y, eight queries, a DNS error -, np=, t=, pct=; guards - the record of the author and of the registered domain, one organization, a subdomain that exists, t=n | 45 | 0 | ~~[V-45](FINDINGS.md#v-45), [V-46](FINDINGS.md#v-46), [V-47](FINDINGS.md#v-47), [V-48](FINDINGS.md#v-48), [V-49](FINDINGS.md#v-49)~~ fixed |
| RFC 9989 §5.4, §7.4, §9.1: a message that fails under p=reject with nothing else against it, policy.dmarc in Authentication-Results; guards - an SPF record with -all, p=none, a domain without a record | 7 | 0 | ~~[V-50](FINDINGS.md#v-50), [V-51](FINDINGS.md#v-51)~~ fixed |
| RFC 9990 §3.1, §3.5, Appendix A the DMARC aggregate report: valid by its schema, policy_test_mode, np, testing and discovery_method, the disposition pass, fo without ruf; a size behind the address; guards - the sample report of the RFC, p=none, fo with ruf | 24 | 0 | ~~[R-30](FINDINGS.md#r-30), [R-31](FINDINGS.md#r-31), [R-32](FINDINGS.md#r-32), [R-33](FINDINGS.md#r-33)~~ fixed |
| RFC 9990 §4, RFC 9991 §2, §5 the destinations of a DMARC report: the consent of another customer of a registry, the ruf of a record with psd=y; guards - one organization, psd=n, no psd | 7 | 0 | ~~[R-34](FINDINGS.md#r-34), [R-35](FINDINGS.md#r-35)~~ fixed |
| RFC 6376 §3.1, §3.5 the generated DKIM key: a domain and a selector in U-labels, a selector used twice; guards - A-labels, a selector with a dot, two selectors | 7 | 0 | ~~[V-52](FINDINGS.md#v-52), [V-53](FINDINGS.md#v-53)~~ fixed |
| RFC 5321 §2.1, §4.4 sending by MailSender and SMTPSubmissionClient: a message with a Return-Path, folded, twice, in other case, a recipient without a domain among others and alone; guards - a message without one, "Return-Path" in the body, a recipient with a domain | 19 | 0 | ~~[C-35](FINDINGS.md#c-35), [C-36](FINDINGS.md#c-36)~~ fixed |
| RFC 5321 §7.2 blind copies in a stored message: one and two beside a named recipient; guards - the recipient of To, a blind one alone, both are to be found | 5 | 0 | ~~[S-100](FINDINGS.md#s-100)~~ fixed |
| RFC 5322 §3.6, §4.5, §4.5.3 repeated header fields: To, Cc, Bcc and their envelope, From, Subject, Date, Sender; guards - one field of each, MimeMessage | 10 | 0 | ~~[E-79](FINDINGS.md#e-79), [E-80](FINDINGS.md#e-80)~~ fixed |
| RFC 2045 §5.1, RFC 2046 §4.1.1, §4.5.1 the media type of an attachment: a PDF, a picture, a text in Latin-1 without a type given, a type the library does not know, written and read; guards - a text in UTF-8, a type it knows | 9 | 0 | ~~[E-81](FINDINGS.md#e-81), [E-82](FINDINGS.md#e-82)~~ fixed |
| RFC 8460 §4.4, RFC 7159 §6, §8.1 the JSON of a TLS report: a count with a fraction of zero or an exponent, a byte order mark; guard - white space | 4 | 0 | ~~[I-12](FINDINGS.md#i-12)~~ fixed |
| RFC 5322 §3.6 a built message without To, with blind copies or a Cc alone, without Subject; guard - all of them | 4 | 0 | ~~[E-83](FINDINGS.md#e-83)~~ fixed |
| RFC 2046 §5.1.2, RFC 5321 §7.8, RFC 9580 §13.14 nesting: 2000 multiparts in each other, read and stored by a server that answers requests for a receipt, layers of compression around a signature; guards - a few levels | 7 | 0 | ~~[E-84](FINDINGS.md#e-84)~~ fixed |
| RFC 5322 §3.2.2, §3.3 a Date of 600000 opening parentheses; guards - a comment behind the zone, a nested one, none | 4 | 0 | ~~[E-85](FINDINGS.md#e-85)~~ fixed |
| RFC 5322 §2.1, §4, §4.2, Appendix A.6.3 a folded field with a line of white space alone; guards - in the header of a part, at the begin of the body | 3 | 0 | ~~[E-86](FINDINGS.md#e-86)~~ fixed |
| RFC 5321 §3.8, §4.1.1.1, §4.1.1.5, RFC 3207 §4.2, RFC 4616 §2, RFC 8314 §4.3 the session: RSET before EHLO and behind STARTTLS, a BDAT chunk that arrives slowly, user names that SASLprep makes the same, the tls clause; guards - MAIL before EHLO, RSET behind it, DATA that arrives slowly, a chunk that stops, a name as it is stored, cleartext | 16 | 0 | ~~[S-101](FINDINGS.md#s-101), [S-102](FINDINGS.md#s-102), [S-103](FINDINGS.md#s-103), [S-104](FINDINGS.md#s-104)~~ fixed |
| RFC 7208 §5.3, §5.4, §5.6, §7.1 a domain-spec with "/" in it, beside a prefix length; guards - prefix lengths, good and bad; the two tests of the OpenSPF suite are in the row of the interop tests | 8 | 0 | ~~[V-54](FINDINGS.md#v-54)~~ fixed |
| RFC 9989 §4.7, §4.10.1, §5.3.1, RFC 6376 §3.2, RFC 5322 §3.4.1 the author domain: with "_", "-" and "!" below a domain of p=reject, a record with a tag twice; guards - a host name below it, a domain without a policy, a record with every tag once | 9 | 0 | ~~[V-55](FINDINGS.md#v-55), [V-57](FINDINGS.md#v-57)~~ fixed |
| RFC 8601 §2.7.1, §5, RFC 6008 §4 Authentication-Results: two signatures of one message, forged fields of this server that are not well-formed; guards - one signature, a field of another server, one whose name only begins the same | 9 | 0 | ~~[S-105](FINDINGS.md#s-105), [V-56](FINDINGS.md#v-56)~~ fixed |
| RFC 8058 §3.1, §4, RFC 6376 §5.4.1 the header fields of a signature without a configured list: List-Unsubscribe and List-Unsubscribe-Post, Reply-To, Cc, In-Reply-To, References, List-Id; guard - From and Subject are covered, Received is not | 7 | 0 | ~~[V-58](FINDINGS.md#v-58)~~ fixed |
| RFC 6531 §3.1 a parameter behind SMTPUTF8 in the reply to EHLO; guard - another keyword that begins the same | 2 | 0 | ~~[C-37](FINDINGS.md#c-37)~~ fixed |
| RFC 5321 §3.3, §4.2.1, §6.1, RFC 3464 §2.3.3, §2.3.4, RFC 3463 §3.1 recipients refused and the message with them: for good, for now, each in its own way; 250 to DATA; guards - both refused alike, one recipient alone, the status of a refusal | 9 | 0 | ~~[O-52](FINDINGS.md#o-52), [D-28](FINDINGS.md#d-28)~~ fixed |
| RFC 6698 §2.1.1, RFC 5280 §4.2.1.12 DANE-TA and the extended key usage: a certificate for TLS clients, for code signing; guards - none named, anyExtendedKeyUsage | 4 | 0 | ~~[N-13](FINDINGS.md#n-13)~~ fixed |
| RFC 5322 §3.2.2, §4.3, §4.4, RFC 2231 §3, RFC 2183 §2.8 the obsolete and the rare: dates without white space, read and submitted, white space behind a route, sections of a parameter without the first, a comment between two words; guards - each in its usual form | 25 | 0 | ~~[E-87](FINDINGS.md#e-87), [E-88](FINDINGS.md#e-88), [E-89](FINDINGS.md#e-89), [E-90](FINDINGS.md#e-90)~~ fixed |
| RFC 2046 §5.2.1, RFC 2045 §6.4, RFC 2047 §2 what is written: a message attached as a file, the line of an encoded word with the comma behind it; guards - files of other types, one mailbox alone | 5 | 0 | ~~[E-91](FINDINGS.md#e-91), [E-92](FINDINGS.md#e-92)~~ fixed |
| RFC 2046 §4.1.2, RFC 2049 §2 charsets by their registered names: Windows-31J, CP936, windows-936, ISO-8859-6-E, -6-I and -8-E; guards - the same by other names | 10 | 0 | ~~[E-93](FINDINGS.md#e-93)~~ fixed |
| RFC 3156 §4, §5, RFC 9580 §5.2.1, §5.2.3.35 OpenPGP: multiparts of other protocols, signatures of eight other types under a message and in an encryption, the fingerprint of the key; guards - both types of a document, the Key ID, a signature that names its key by the fingerprint alone; the 28 tests with GnuPG are in the row of the interop tests | 18 | 0 | ~~[G-23](FINDINGS.md#g-23), [G-24](FINDINGS.md#g-24), [G-25](FINDINGS.md#g-25)~~ fixed |
| RFC 8460 §4.4, RFC 9990 Appendix A the totals of a report that arrived: counts whose sum is above 2^63; guard - counts that are added | 3 | 0 | ~~[I-13](FINDINGS.md#i-13)~~ fixed |
| RFC 6376 §3.2, §3.5, §6.1.1, §6.1.2, RFC 8617 §4.1.2, §4.1.3, RFC 2047 §4.1, §6.3, RFC 4648 §3.5 the corpora of others: tag-lists with an empty tag, one without "=" and a name that is none, in signatures, key records and ARC sets, i= in dkim-quoted-printable, an AMS over an ARC-Seal, base64 with pad bits; guards - unknown tags, a semicolon at the end, another domain in i=, an AMS over an AAR, base64 without padding | 33 | 0 | ~~[V-59](FINDINGS.md#v-59), [V-60](FINDINGS.md#v-60), [A-22](FINDINGS.md#a-22), [A-23](FINDINGS.md#a-23), [E-94](FINDINGS.md#e-94)~~ fixed |
| RFC 5891 §5.4, RFC 5892, RFC 6531 §3.3 U-labels with characters that are DISALLOWED, RFC 6533 §3 ORCPT in unitext in an internationalized report; guards - letters, digits and marks of many scripts, A-labels, an ORCPT in ASCII | 19 | 0 | ~~[D-29](FINDINGS.md#d-29), [S-106](FINDINGS.md#s-106)~~ fixed |
| RFC 6531 §3.7.4.2, RFC 5321 §4.2 replies to a mailbox, a parameter and a domain in UTF-8; guards - ASCII ones, VRFY, relaying refused, a policy of DMARC | 12 | 0 | ~~[S-107](FINDINGS.md#s-107)~~ fixed |
| RFC 9990 §3.1.1.8 source_ip of a link-local client; guards - IPv4, IPv6, IPv4 mapped into IPv6 | 4 | 0 | ~~[R-36](FINDINGS.md#r-36)~~ fixed |
| RFC 4616 §2, RFC 4954 §4, §6 `FileUserStore`: names and passwords in decomposed form, a file that changes; the authorization identity; guards - the forms of the file, another password, an account added and one removed | 18 | 0 | ~~[S-108](FINDINGS.md#s-108), [S-109](FINDINGS.md#s-109), [S-110](FINDINGS.md#s-110)~~ fixed |
| RFC 7671 §5.2.2, §5.2.3 DANE-TA(2) Cert(0) Full(0) and SPKI(1) Full(0) with a server that does not send the anchor; guards - one that does, another anchor, an expired certificate, a digest | 12 | 0 | ~~[N-14](FINDINGS.md#n-14)~~ fixed |
| `Message_Id`: equality and hash code, under the Turkish culture too - no requirement of an RFC but that an id is that of one message (RFC 5322 §3.6.4) | 6 | 0 | ~~[E-95](FINDINGS.md#e-95)~~ fixed |
| RFC 5321 §4.5.4.1, §5.1, RFC 2181 §11 a backlog for one destination beside a message for another; MX hosts with an underscore; guards - a small backlog, an MX host with a host name | 7 | 0 | ~~[O-53](FINDINGS.md#o-53), [O-54](FINDINGS.md#o-54)~~ fixed |
| RFC 6533 §3, §5, RFC 8098 §3.2.3 Original-Recipient in the header of an SMTPUTF8 message, and in the receipt for one; guards - a message without SMTPUTF8, an address in ASCII, in escapes | 9 | 0 | ~~[K-25](FINDINGS.md#k-25), [K-26](FINDINGS.md#k-26)~~ fixed |
| RFC 3461 §5.2.5 a delay is reported once, over restarts; RFC 5321 §5.1 EHLO refused by the first MX host; guards - a relay that keeps running, a 421 | 5 | 0 | ~~[O-55](FINDINGS.md#o-55), [O-56](FINDINGS.md#o-56)~~ fixed |
| RFC 1034 §3.6.2, RFC 2181 §11, RFC 6376, RFC 9989 §4.10.1, RFC 8461 §3.1, §8.2 DKIM keys, DMARC and MTA-STS records behind a CNAME, through the real DNS client; guards - behind a host name, behind no alias | 13 | 0 | ~~[M-13](FINDINGS.md#m-13), [V-61](FINDINGS.md#v-61)~~ fixed |
| RFC 5321 §3.3, §4.2.1 the connection lost after the message, one recipient refused; guards - refused for now, accepted | 3 | 0 | ~~[O-57](FINDINGS.md#o-57)~~ fixed |
| RFC 8446 §6.1 close_notify of the server after QUIT and after a 421, with STARTTLS and implicit TLS, of the submission client and of the relay; guards - an alert that is sent is seen, none while the session goes on | 7 | 0 | ~~[S-111](FINDINGS.md#s-111), [C-38](FINDINGS.md#c-38), [O-58](FINDINGS.md#o-58)~~ fixed |
| RFC 5321 §4.1.1 spaces and tabs before the CR LF of every command; guards - the commands that take them already | 16 | 0 | ~~[S-112](FINDINGS.md#s-112)~~ fixed |
| RFC 5802 §5.1, §9, RFC 7677 §4 the user name as SASLprep has it, an iteration count of 100 million; guards - names in ASCII, 600000 iterations | 7 | 0 | ~~[C-41](FINDINGS.md#c-41), [C-39](FINDINGS.md#c-39)~~ fixed |
| RFC 2920 §3.1 a group of commands larger than the windows of TCP; guard - a small one | 2 | 0 | ~~[C-40](FINDINGS.md#c-40)~~ fixed |
| RFC 5321 §4.5.3.1.7, RFC 1870 §6 SIZE= of a relayed message; guard - none to a next hop without SIZE | 2 | 0 | ~~[O-59](FINDINGS.md#o-59)~~ fixed |
| RFC 5322 §4.5, RFC 8689 §5 the field in its obsolete form; guard - in lower case and without a space | 3 | 0 | ~~[O-60](FINDINGS.md#o-60)~~ fixed |
| RFC 6376 §3.6.1 p= as an RSAPublicKey, for DKIM and for ARC; guards - as a SubjectPublicKeyInfo, a key of 512 bits, another key | 5 | 0 | ~~[V-62](FINDINGS.md#v-62), [A-24](FINDINGS.md#a-24)~~ fixed |
| RFC 7208 §4.6.4 the elapsed time of check_host(); guard - an evaluation of 12 seconds | 2 | 0 | ~~[V-63](FINDINGS.md#v-63)~~ fixed |
| RFC 2045 §6.8 foreign characters in the base64 of a report; the name of its file under the Thai, Persian and Saudi cultures - no requirement of an RFC; guards - German, none | 6 | 0 | ~~[T-24](FINDINGS.md#t-24), [T-25](FINDINGS.md#t-25)~~ fixed |
| RFC 7372 §4 a message that fails SPF, DKIM and DMARC; guard - SPF alone | 2 | 0 | ~~[S-113](FINDINGS.md#s-113)~~ fixed |
| RFC 4954 §6 432, 454, 534 and 535, by the submission client and the relay; RFC 2195 §2 CRAM-MD5; interop with curl, msmtp, s-nail, NeoMutt and aiosmtpd; guards - a mechanism that is taken, a wrong password | 23 | 0 | ~~[C-44](FINDINGS.md#c-44), [O-63](FINDINGS.md#o-63), [C-42](FINDINGS.md#c-42)~~ fixed |
| RFC 5321 §4.2 reply codes whose first digit is 1, 6 or 9; guards - 459, 599 | 5 | 0 | ~~[O-61](FINDINGS.md#o-61)~~ fixed |
| RFC 5321 Appendix B, RFC 5322 §3.6.3 a message with a Bcc field and neither To nor Cc; guard - one with a To field | 3 | 0 | ~~[C-43](FINDINGS.md#c-43), [O-62](FINDINGS.md#o-62)~~ fixed |
| RFC 5891 §5.4, RFC 5893 §2 labels that break the Bidi rule in MAIL; guards - Hebrew and Arabic labels that keep to it | 8 | 0 | ~~[S-114](FINDINGS.md#s-114)~~ fixed |
| RFC 5322 §2.1.1, RFC 5321 §4.5.3.1.6 the lines `ArcSealer` writes, over 70 DKIM signatures and with 20 results; guards - two of each, and that the set validates | 5 | 0 | ~~[A-25](FINDINGS.md#a-25)~~ fixed |
| RFC 2047 §5, RFC 2046 §5.1.1 a boundary of the form of an encoded word, `MimeMessage` and `EMail`; guards - one that only resembles it | 4 | 0 | ~~[E-96](FINDINGS.md#e-96)~~ fixed |
| RFC 4954 §4, RFC 4013 §2 the user name of PLAIN and LOGIN, by the submission client and the relay; guards - names that are prepared already | 8 | 0 | ~~[C-45](FINDINGS.md#c-45), [O-64](FINDINGS.md#o-64)~~ fixed |
| RFC 5802 §5.1, §7 optional extensions in the server-first-message, once and twice; guard - two different ones | 3 | 0 | ~~[C-46](FINDINGS.md#c-46)~~ fixed |
| The time it takes to make the subject of a reply to a subject of 300,000 characters (no requirement of an RFC); guards - of 300 characters | 4 | 0 | ~~[E-97](FINDINGS.md#e-97)~~ fixed |
| The memory a look at a queue with 150 messages of 1 MB takes (no requirement of an RFC; RFC 5321 §4.5.4.1 has the queue); guard - 5 messages | 2 | 0 | ~~[O-65](FINDINGS.md#o-65)~~ fixed |
| RFC 5321 §3.3, §4.2, §4.2.1 each combination of 250, 4yz and 5yz to MAIL, three RCPT, DATA and the message, by the submission client, the relay and its queue, with and without PIPELINING and CHUNKING; §4.1.4 sessions of 60 commands in any order against a model of the server | 11 | 0 | ~~[C-47](FINDINGS.md#c-47)~~ fixed |
| RFC 2047 §5, RFC 2231, RFC 2045 §6.7 messages made at random, read by CPython's `email`; RFC 6066 §3 the server name the submission client sends - a name with a dot at its end, in capitals, in A-labels, an address | 6 | 0 | - |
| RFC 5892 §2.4, §3 the blocks whose code points no U-label has | 3 | 0 | ~~[S-115](FINDINGS.md#s-115)~~ fixed |
| RFC 6890 §2.2.3, RFC 9637 §4, RFC 9602 §6 an MX host at an IPv6 address that is not global | 3 | 0 | ~~[P-8](FINDINGS.md#p-8)~~ fixed |
| RFC 8460 §3, §5.5 a TLSRPT record that cannot be looked up when the report is due; a guard - what was reported is not reported again | 3 | 0 | ~~[T-26](FINDINGS.md#t-26)~~ fixed |
| RFC 6376 §3.4 60,000 header fields and bodies in both canonicalizations, compared with a second implementation; the time 27 parsers take for 32 and 128 KB of the same few characters | 0 | 0 | - |
| interop with nullmailer 2.2, by hand: STARTTLS, implicit TLS, AUTH, a wrong password, a body with leading dots | 0 | 0 | - |
| RFC 7672 §2.2.2 an "insecure CNAME": an alias in a signed zone for a host in one that is not; guards - a record that matches, an alias in no signed zone | 3 | 0 | ~~[N-15](FINDINGS.md#n-15)~~ fixed |
| RFC 5802 §5 the salt for a name without an account; guards - the salt of an account, and of two names | 2 | 0 | ~~[S-116](FINDINGS.md#s-116)~~ fixed |
| RFC 4013 §2.2, RFC 5891 §5.4 the normalization of a password and what a U-label is, where .NET has no ICU; guards - the same with ICU, in a process of its own | 4 | 0 | ~~[S-117](FINDINGS.md#s-117)~~ fixed |
| RFC 4291 §2.5.1, RFC 9099 §2.1.8 the limits per client and the next address of the same /64; guards - another /64, IPv4 | 8 | 0 | ~~[L-6](FINDINGS.md#l-6)~~ fixed |
| RFC 5321 §6.1, RFC 4954 §6 a smart host that refuses the relay's credentials - 535, 534 -, or offers no AUTH or no mechanism the relay has; guards - 454, a refusal of the message itself | 6 | 0 | ~~[O-66](FINDINGS.md#o-66)~~ fixed |
| RFC 9325 §4.1, §4.2 the cipher suites of TLS 1.2 on the submission port with implicit TLS; guards - none with NULL, 3DES or DHE, the recommended ones, and those first | 7 | 0 | ~~[T-27](FINDINGS.md#t-27)~~ fixed |
| RFC 5248 the enhanced status codes in the code, compared with the IANA registry; RFC 9525 the names of a certificate, read | 0 | 0 | - |
| interop with Perl's Net::SMTP: STARTTLS, AUTH PLAIN, 8BITMIME and the parameters of DSN | 1 | 0 | - |
| RFC 5321 §6.1 120 messages of 12 sessions at once, through the file queue, to a next hop that takes all, or refuses 30 percent of the recipients for now | 2 | 0 | - |
| RFC 5321 §4.1.4, RFC 3030 §2, RFC 2920 §3.2 60 sessions of 60 commands in no order, one by one and pipelined, compared with a model | 2 | 0 | - |
| RFC 9325 §3.1.1 a submission server of TLS 1.2; a guard - no password over RSA key transport | 2 | 0 | ~~[C-48](FINDINGS.md#c-48)~~ fixed |
| RFC 6540 §2 a submission server with an AAAA record alone; guards - an A record alone, and both | 3 | 0 | ~~[C-49](FINDINGS.md#c-49)~~ fixed |
| RFC 4954 §14 no password for a server whose certificate is of no known authority or of another name, by the relay and the submission client; guards - one the operator vouches for, a message without a password | 6 | 0 | - |
| RFC 5321 §4.2, §3.8 a callback of the application that throws: the sender, the domain, the DMARC decision; guards - each of them working | 6 | 0 | ~~[S-118](FINDINGS.md#s-118)~~ fixed |
| a client that never reads its replies, and its session and `Stop()`; a guard - one that reads slowly | 3 | 0 | ~~[S-119](FINDINGS.md#s-119)~~ fixed |
| a handed-over socket that was closed; a guard - the other ports | 2 | 0 | ~~[S-120](FINDINGS.md#s-120)~~ fixed |
| RFC 8689 §4.1 REQUIRETLS and submission to the application; a guard - without the option | 2 | 0 | ~~[S-121](FINDINGS.md#s-121)~~ fixed |
| who may read the store, the queue and the file of the accounts, on Linux | 3 | 0 | ~~[L-7](FINDINGS.md#l-7)~~ fixed |
| RFC 7672 §2.2, RFC 4616 §5 a password and TLSA records of no use; guards - a valid certificate, no record | 4 | 0 | ~~[P-9](FINDINGS.md#p-9)~~ fixed |
| RFC 8461 §5, RFC 7672 §2.2 an enforced policy and TLSA records of no use; guards - a valid certificate, no record | 4 | 0 | ~~[M-14](FINDINGS.md#m-14)~~ fixed |
| RFC 5321 §4.5.4.1 a backlog for a dead destination, and the retries of others; a guard - a short one | 2 | 0 | ~~[O-67](FINDINGS.md#o-67)~~ fixed |
| RFC 3461 §5.2.5 the delay notice of messages that are held back; a guard - the one that is tried | 2 | 0 | ~~[D-30](FINDINGS.md#d-30)~~ fixed |
| RFC 8689 §5 the report on a local delivery and REQUIRETLS; a guard - without the option | 2 | 0 | ~~[D-31](FINDINGS.md#d-31)~~ fixed |
| the statistics of the queue; a guard - an empty one | 2 | 0 | ~~[O-68](FINDINGS.md#o-68)~~ fixed |
| a message sent twice through `NullMailer`; a guard - what it keeps | 2 | 0 | ~~[C-50](FINDINGS.md#c-50)~~ fixed |
| the password and the trace log of the submission client; a guard - SCRAM | 3 | 0 | ~~[C-51](FINDINGS.md#c-51)~~ fixed |
| RFC 5321 §3.1, §4.2.3 a greeting of 421 or 554, as the client reports it; a guard - a login that is refused | 3 | 0 | ~~[C-52](FINDINGS.md#c-52)~~ fixed |
| a message that waits for another beyond its own timeout; a guard - one that gets its turn | 2 | 0 | ~~[C-53](FINDINGS.md#c-53)~~ fixed |
| RFC 5321 §5.1 how many hosts are tried for one message; a guard - a few are all tried | 2 | 0 | ~~[O-69](FINDINGS.md#o-69)~~ fixed |
| RFC 9325 §4.1 a password over RSA key transport, on Windows; a guard - with forward secrecy | 2 | 0 | ~~[P-10](FINDINGS.md#p-10)~~ fixed |
| RFC 5802 §7, RFC 7677 §4 what tells an account from none: the iteration count, and the time of PLAIN; guards - 4096 iterations, the right password | 4 | 0 | ~~[S-122](FINDINGS.md#s-122)~~ fixed |
| RFC 9990 §3.5, §4 a DMARC report when the DNS or the queue fails for a moment; guards - a consent refused, a report sent once | 5 | 0 | ~~[R-37](FINDINGS.md#r-37)~~ fixed |
| RFC 8460 §3 how many addresses get a TLS report; a guard - a few all do | 2 | 0 | ~~[T-28](FINDINGS.md#t-28)~~ fixed |
| RFC 8460 §5.5 a TLS report the queue could not take | 1 | 0 | ~~[T-29](FINDINGS.md#t-29)~~ fixed |
| RFC 8461 §3.2, §3.3 the memory of cached policies; a guard - one that is used is kept | 2 | 0 | ~~[L-8](FINDINGS.md#l-8)~~ fixed |
| RFC 8689 §6 the automatic receipt and REQUIRETLS; a guard - without the option | 2 | 0 | ~~[K-27](FINDINGS.md#k-27)~~ fixed |
| RFC 5322 §2.2 the name of a header field an application adds; guards - names that are right | 8 | 0 | ~~[E-98](FINDINGS.md#e-98)~~ fixed |
| RFC 5322 §3.6.4 the Message-ID an application gives; a guard - one that is right | 4 | 0 | ~~[E-99](FINDINGS.md#e-99)~~ fixed |
| RFC 2046 §5.2.1 the memory for a message in a message in a message; a guard - two levels | 2 | 0 | ~~[L-9](FINDINGS.md#l-9)~~ fixed |
| RFC 2045 §6.2, RFC 8460 §6.3 a gzipped report in binary; a guard - one in 8bit | 2 | 0 | ~~[I-14](FINDINGS.md#i-14)~~ fixed |
| the memory of a queue that is opened, and of one that is filled; guards - five messages | 4 | 0 | ~~[O-70](FINDINGS.md#o-70)~~ fixed |
| RFC 5321 §5.1 the relay among the MX hosts, by its address; guards - by its name, another host | 3 | 0 | ~~[O-71](FINDINGS.md#o-71)~~ fixed |
| RFC 2047 §2, RFC 2231 §7 characters beside US-ASCII in encoded words and file names; guards - letters, encoded ones | 7 | 0 | ~~[E-100](FINDINGS.md#e-100)~~ fixed |
| control characters of a client in the log: SCRAM, PLAIN, certificates, commands; guards - what is logged without them | 9 | 0 | ~~[S-123](FINDINGS.md#s-123)~~ fixed |
| RFC 5802 §9 the exchange of SCRAM in the log | 1 | 0 | ~~[S-124](FINDINGS.md#s-124)~~ fixed |
| RFC 5321 §4.2 control characters of a reply in the log of the relay; a guard - a reply without | 3 | 0 | ~~[O-72](FINDINGS.md#o-72)~~ fixed |
| what is read for a look at a queue in which nothing is due; a guard - two small messages | 2 | 0 | ~~[O-73](FINDINGS.md#o-73)~~ fixed |
| 21 kinds of messages that take time to read, of 512 KB and 2 MB, through the server | 0 | 0 | - |
| RFC 5321 §4.3.1 a server started again; a guard - one that was stopped | 2 | 0 | ~~[S-125](FINDINGS.md#s-125)~~ fixed |
| RFC 5321 §6.1 two queues on one directory; a guard - one after the other | 2 | 0 | ~~[O-74](FINDINGS.md#o-74)~~ fixed |
| the memory for very many header fields; a guard - 2,000, and a large body | 2 | 0 | ~~[L-10](FINDINGS.md#l-10)~~ fixed |
| RFC 3030 §2 the memory of a chunk after RSET; a guard - a chunk that was refused | 2 | 0 | ~~[L-11](FINDINGS.md#l-11)~~ fixed |
| how the lines of a message are sent after DATA; a guard - BDAT | 2 | 0 | ~~[C-54](FINDINGS.md#c-54)~~ fixed |
| the text of a message in the trace log of the client; a guard - BDAT | 2 | 0 | ~~[C-55](FINDINGS.md#c-55)~~ fixed |
| a test of the first rounds that is in none of the rows above: the runs have always had one more than they add up to | 1 | 0 | — |
| **Total** | **3523** | **0** | |

## External test partners

What is wired up today, and what is worth adding next — chosen for what each
one can tell us that the others cannot.

### In use

| Tool | Direction | What it contributes |
|---|---|---|
| **swaks** | client → Hermod | the postmaster's standard probe: plain, `--pipeline`, STARTTLS, implicit TLS, AUTH PLAIN/LOGIN |
| **CPython `smtplib`** | client → Hermod | an independent client stack in the standard library: `send_message`, `starttls`, `login`, `SMTP_SSL`, `SMTPUTF8` |
| **OpenSSL `s_client -starttls smtp`** | client → Hermod | the STARTTLS reference most TLS scanners build on; TLS 1.2/1.3 accepted, 1.1 refused |
| **Postfix `smtp-sink`** | Hermod client → server | a server whose quirks are switches: `-e` (no ESMTP), `-8` (no 8BITMIME), `-Q DATA` (421 mid-transaction), message dumps |
| **Postfix `smtpd` and `smtp`** | both | a private instance per test (`postfix -c`, its own `main.cf`, queue and log): Postfix delivering to Hermod as next hop - plain, two recipients, SMTPUTF8, enforced STARTTLS - and Hermod's outbound client relaying through a strict Postfix (no bare LFs, FQDN HELO, RFC 821 envelopes) to smtp-sink, whose dump shows the DSN parameters as forwarded |
| **GnuPG** | both | OpenPGP in PGP/MIME (RFC 3156, RFC 9580): what Hermod signs and encrypts GnuPG verifies and decrypts, and the other way round, with RSA, Ed25519, NIST P-256 and Brainpool keys |
| **The OpenSPF test suite** | → Hermod's SPF check | 203 cases of RFC 7208 with their zones and expected results, read from the Debian package python3-spf |

### Recommended next, by value

1. **SEC Consult `smtp-smuggling-tools`.** The scanner published with the
   smuggling research. A second, independent opinion on S-1, and a standing
   regression check for its fix.
2. **`pyspf` with the OpenSPF test suite (`rfc7208-tests.yml`).** Hundreds of
   SPF cases, each with its own DNS zone data. Hermod's `DNSVerifier` already
   takes an `IDNSClient`, so the suite's zones can be fed through
   `StubDnsClient` and every case run offline — the largest gain in coverage per
   line of glue code.
3. **`dkimpy` and `authheaders`.** `dkimsign`/`dkimverify` and
   `arcsign`/`arcverify` in both directions against Hermod's `DkimSigner`,
   `ArcSealer`, `ArcValidator` (Hermod's README reports one-off checks against
   dkimpy; this makes them a standing test), and `authheaders` as an oracle for
   the `Authentication-Results:` field Hermod writes.
4. **`testssl.sh --starttls smtp`.** Protocols, cipher order, certificate
   handling and the known TLS vulnerability checks on ports 25/587/465 — a TLS
   audit rather than a handshake test.
5. **`aiosmtpd`.** A scriptable SMTP server in Python with STARTTLS, AUTH and
   SMTPUTF8 — a second independent server for the client tests, cheap to run in
   CI next to `ScriptedSmtpServer`.

Further out: **Exim** (a second MTA family with its own reading of the
grammar), **OpenSMTPD** (a third), **GnuTLS `gnutls-cli --starttls-proto=smtp`**
(a second TLS stack next to OpenSSL), **`posttls-finger`** from Postfix
together with Hermod's DNS server from the DNS suite (DANE/TLSA end to end),
**`smtp-source`** for concurrency and the rate limiter, and **SharpFuzz** or
**boofuzz** for the parsers that Hermod's own README notes have never been
fuzzed. Capture servers like Mailpit or GreenMail add little here: they are
lenient by design.

## License

Apache 2.0, like Hermod. See [LICENSE](LICENSE).
