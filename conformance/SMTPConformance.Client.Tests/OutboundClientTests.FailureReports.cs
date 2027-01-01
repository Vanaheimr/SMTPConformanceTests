using System.Diagnostics;
using System.Net;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The DMARC failure report on its way to the domain owner: the reporter makes it of a message
    /// it did not write, and the relay hands it to the server of the ruf address - which need not
    /// offer more than RFC 5321 asks of it.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region R-22, R-23: a failure report the relay does not hand over

        // RFC 7489 §7.3: "Where multiple URIs are selected to receive failure reports, the report
        // generator MUST make an attempt to deliver to each of them." RFC 6522 §3, of a report on a
        // path that "is not guaranteed to be 8-bit or binary capable": the message returned "MAY be
        // re-encoded into a legal 7-bit MIME message or the text/rfc822-headers media type MAY be
        // used"; §4: headers that "require encoding to make them legal 7-bit content ... MAY be
        // encoded with quoted-printable".

        public static IEnumerable<TestCaseData> FailureReports()
        {

            TestCaseData Case(String Name, String Field, String[] Extensions, String Finding, String Domain = "policy.test")
                => new TestCaseData(Field, Extensions, Domain).SetName($"A failure report reaches the server of its ruf address: {Name}")
                                                      .SetProperty("Finding", Finding);

            yield return Case("a UTF-8 Subject, a server without 8BITMIME",
                              "Subject: Gr\u00FC\u00DFe",                [ "PIPELINING" ],              "R-22");

            yield return Case("a header line of 1210 octets, a server without BINARYMIME",
                              $"X-Padding: {new String('x', 1199)}",     [ "PIPELINING", "8BITMIME" ],  "R-23");

            yield return Case("a UTF-8 Subject, a server with 8BITMIME (a guard)",
                              "Subject: Gr\u00FC\u00DFe",                [ "PIPELINING", "8BITMIME" ],  "R-22");

            yield return Case("a Subject in US-ASCII, a server with no extension (a guard)",
                              "Subject: Greetings",                      [ ],                           "R-22");

            // RFC 6068 §2: "When the internationalized domain name is used to compose a message, the
            // name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA)
            // encoding [RFC5891] where appropriate".
            yield return Case("an internationalized domain, percent-encoded, a server without SMTPUTF8",
                              "Subject: Greetings",                      [ "PIPELINING", "8BITMIME" ],  "R-26",  "b%C3%BCcher.test").
                             SetCategory(TestCategories.KnownIssue);

            yield return Case("an internationalized domain, in A-labels, a server without SMTPUTF8 (a guard)",
                              "Subject: Greetings",                      [ "PIPELINING", "8BITMIME" ],  "R-26",  "xn--bcher-kva.test");

        }

        [TestCaseSource(nameof(FailureReports))]
        [Description("RFC 7489 §7.3: \"the report generator MUST make an attempt to deliver to each of them\" - the URIs selected to receive failure reports; RFC 6522 §4: headers that \"require encoding to make them legal 7-bit content ... MAY be encoded with quoted-printable\". The report on a message with this header field goes to a server with these extensions, and arrives")]
        public async Task A_failure_report_reaches_the_server_of_its_ruf_address(String Field, String[] Extensions, String Domain)
        {

            var script = new SmtpServerScript { Extensions = Extensions };
            await using var server = ScriptedSmtpServer.Start(script);

            var directory = Directory.CreateTempSubdirectory("dmarc-failure-").FullName;
            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();
            var dns       = new StubDnsClient();

            // The consent of a destination outside of policy.test (RFC 7489 §7.1), under either name: R-27.
            foreach (var host in new[] { "xn--bcher-kva.test", "b\u00FCcher.test" })
            {
                var name = $"policy.test._report._dmarc.{host}";
                dns.Answer(name, DNSResourceRecordTypes.TXT, new TXT(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromHours(1), "v=DMARC1"));
            }

            var reporter  = new DmarcReportService(new DmarcAggregator(Path.Combine(directory, "state.json"), logger),
                                                   queue,
                                                   new DNSVerifier(dns, logger),
                                                   new DmarcReportingOptions("Hermod conformance", "DMARC Reports <dmarc-reports@mx.hermod.test>",
                                                                             "dmarc-reports@mx.hermod.test", "mx.hermod.test", TimeSpan.FromDays(1), EnableForensic: true),
                                                   logger);

            var processor = new QueueProcessor(queue, ClientFor(server),
                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 }, logger);

            try
            {

                await reporter.SendForensicAsync(new DmarcEvaluation("policy.test", "policy.test", "none", null, "none", 100, false, false,
                                                                     null, $"mailto:ruf@{Domain}", null,
                                                                     SPFResult.None, "policy.test", false, DkimResult.None, null, false,
                                                                     DmarcResult.Fail, DmarcDisposition.None),
                                                 IPAddress.Parse("192.0.2.25"),
                                                 $"From: <news@policy.test>\r\nTo: <alice@hermod.test>\r\n{Field}\r\n",
                                                 "news@policy.test",
                                                 "mx.hermod.test; dmarc=fail header.from=policy.test");

                var report   = queue.Queued.Single();

                await processor.StartAsync();

                var deadline = Stopwatch.StartNew();
                while (deadline.Elapsed < TimeSpan.FromSeconds(10) &&
                       report.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                    await Task.Delay(50);

                await processor.StopAsync();
                await server.WhenIdleAsync();

                Assert.That(script.Transactions.Count(transaction => transaction.RcptToLines.Any(rcpt => rcpt.Contains("ruf@" + (Domain == "b%C3%BCcher.test" ? "xn--bcher-kva.test" : Domain)))),
                            Is.EqualTo(1),
                            $"{report.Status}\n--- relay log ---\n{logger}{Explain(server)}");

            }
            finally
            {
                await processor.DisposeAsync();
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        #endregion

    }

}
