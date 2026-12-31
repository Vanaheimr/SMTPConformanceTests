# Working on SMTPConformanceTests

This repository tests the SMTP stack of Vanaheimr Hermod against the RFCs: the
server, the submission client, the outbound relay and its queue, and the mail
formats and reports around them. The stack itself is not here. It is in the
submodule `libs/Hermod`. Use English for code, comments, documentation and
commit messages.

## Find the right file

| Area | Where |
| --- | --- |
| The SMTP stack | `libs/Hermod/Hermod/SMTP/`; in it `EMail/` for MIME, the message format and PGP/MIME, `DNSVerifications/` for SPF, DKIM and DMARC, `Arc/`, `Reporting/`, `SMTPSubmissionClient/` |
| The stack's own tests | `libs/Hermod/HermodTests/SMTP/` |
| Raw client, scripted server, server fixture | `src/SMTPConformance.Core/`, no tests in it |
| Tests without network or foreign tools | `conformance/*.Tests/`; the relay is tested in `SMTPConformance.Client.Tests/OutboundClientTests*.cs` |
| Tests against swaks, smtplib, openssl and Postfix | `interop/SMTPInterop.LinuxTools.Tests/` |
| Findings, open and closed | [FINDINGS.md](FINDINGS.md) |
| State, layout, test categories, coverage | [README.md](README.md) |
| Compiler settings of the suite | `build/CommonTestSettings.props`. Not at the root, where it would apply to the submodules as well |

## Build and test

You need the .NET 11 SDK. On Windows, set `core.longpaths` for git.

```sh
git submodule update --init
dotnet build SMTPConformanceTests.slnx -c Release
```

The gate, as CI runs it on Windows and on Debian 13:

```sh
dotnet test SMTPConformanceTests.slnx -c Release --no-build --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Docker&TestCategory!=KnownIssue"
```

- `TestCategory=KnownIssue` runs the open findings. Every one of them is
  expected to fail.
- `Finding=O-45` runs the tests of one finding.
- `TestCategory=WSL` runs the interop tests: inside WSL on Windows, natively on
  Linux. On Linux, run them as root: Postfix does not start otherwise, and its
  tests skip. The packages are in the README.
- The gate takes some minutes. The slowest project is
  `SMTPConformance.Client.Tests`; it can run in two halves, with and without
  `FullyQualifiedName~OutboundClientTests`.
- The nightly runs the interop tests, reports the open findings, and builds
  against the current `master` of the submodules.

## Rules to keep

- **The RFC decides**, not what Hermod does today and not what another server
  does. The description of a test names the section and quotes it. Take a quote
  from the text of the RFC, never from memory. Say so when it is a SHOULD, or no
  requirement at all.
- **Fix the stack in Hermod, not here.** A defect found here becomes a branch
  and a pull request in [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod),
  with a regression test beside the fix. After the merge, the submodule moves
  here. Do not work around a defect in a fixture.
- **Know what would make a test red.** See it fail for the reason it names
  before you trust it. Put guards beside it: the neighbouring cases that are
  right already, and that a fix must not break.
- **A test that did not run must not look like one that passed.** A failed
  `Assume.That` is counted neither as passed nor as failed. Compare the number
  of tests with the number expected, not only the failures. CI and the nightly
  are red when a test gives no result (`build/check-results.sh`); run it on the
  trx logs of your own runs, too (`--logger trx`). Where only a broken test can
  break the assumption, use `Assert.That`.
- **A failure that comes and goes is a finding.** Find out whether the test or
  the stack is at fault before you raise a timeout.
- **The peers share no code with Hermod.** `RawSmtpClient` and
  `ScriptedSmtpServer` do not use its parsers, or a mistake would be made on both
  sides.
- **Every listener of the fixtures takes port 0** and asks where it landed.
- **Do not commit a submodule by accident.** While it is on a branch of its own,
  `git add -A` records a commit nobody else has. Add files by name.

## A finding, from the test to the fix

1. Take the next free ID of its section in FINDINGS.md: `S` server, `C`
   submission client, `O` outbound client, `D` DSN, `M` MTA-STS, `N` DANE, `V`
   authentication of inbound mail, `A` ARC, `R` DMARC reports, `T` TLS reporting,
   `Q` priorities, `L` limits, `P` outbound security, `E` MIME and the message
   format, `I` reports that arrive, `K` MDN, `G` PGP/MIME. IDs are not used
   twice.
2. Tag the tests that fail with `TestCategories.KnownIssue` - on the case, when
   only some cases of a test fail - and with `[Property("Finding", "O-45")]`.
   Guards get the property only.
3. In FINDINGS.md, add a row to the table of open findings and an entry
   `### O-45`: **Open.**, what is wrong, the line in Hermod, the RFC, what
   follows from it, and the names of the tests.
4. In README.md, update the state, the row of the coverage table and the total.
5. When the fix is merged, move the submodule to the merge commit, take off the
   `KnownIssue` tags and keep the property. The row moves to the closed findings
   with a link to the pull request, the entry becomes **Closed** and gets a
   paragraph "Fixed:", and the numbers in README.md follow.

If a `KnownIssue` test passes, its finding is fixed: do step 5.

## Style

Follow the code around you: framework type names (`String`, `Int32`, `Boolean`),
aligned columns, `#region` blocks, and test names that are sentences with
underscores. Large test classes are partial, one file per topic. Keep each
file's line endings. Shell scripts have LF.

## Prepare the change

- Run the gate and the open findings on Windows and on Debian. TLS goes through
  SChannel on one and OpenSSL on the other, and they differ.
- For a change in Hermod, run its tests too, and build them as its CI does:
  `dotnet build HermodTests/HermodTests.csproj -c Release -p:TreatWarningsAsErrors=true`.
  Then run this suite against the branch before it is merged.
- After moving a submodule, check whether Styx, MetrologicalCBOR.NET and
  TOTP.NET have to move with it. Hermod finds them beside itself.
- State which checks you ran and which you left out.
