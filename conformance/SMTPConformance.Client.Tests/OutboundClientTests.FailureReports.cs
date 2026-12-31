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

            TestCaseData Case(String Name, String Field, String[] Extensions, String Finding, Boolean Open)
            {
                var data = new TestCaseData(Field, Extensions).SetName($"A failure report reaches the server of its ruf address: {Name}")
                                                              .SetProperty("Finding", Finding);
                return Open ? data.SetCategory(TestCategories.KnownIssue) : data;
            }

            yield return Case("a UTF-8 Subject, a server without 8BITMIME",
                              "Subject: Gr\u00FC\u00DFe",                [ "PIPELINING" ],              "R-22", Open: true);

            yield return Case("a header line of 1210 octets, a server without BINARYMIME",
                              $"X-Padding: {new String('x', 1199)}",     [ "PIPELINING", "8BITMIME" ],  "R-23", Open: true);

            yield return Case("a UTF-8 Subject, a server with 8BITMIME (a guard)",
                              "Subject: Gr\u00FC\u00DFe",                [ "PIPELINING", "8BITMIME" ],  "R-22", Open: false);

            yield return Case("a Subject in US-ASCII, a server with no extension (a guard)",
                              "Subject: Greetings",                      [ ],                           "R-22", Open: false);

        }

        [TestCaseSource(nameof(FailureReports))]
        [Description("RFC 7489 §7.3: \"the report generator MUST make an attempt to deliver to each of them\" - the URIs selected to receive failure reports; RFC 6522 §4: headers that \"require encoding to make them legal 7-bit content ... MAY be encoded with quoted-printable\". The report on a message with this header field goes to a server with these extensions, and arrives")]
        public async Task A_failure_report_reaches_the_server_of_its_ruf_address(String Field, String[] Extensions)
        {

            var script = new SmtpServerScript { Extensions = Extensions };
            await using var server = ScriptedSmtpServer.Start(script);

            var directory = Directory.CreateTempSubdirectory("dmarc-failure-").FullName;
            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();

            var reporter  = new DmarcReportService(new DmarcAggregator(Path.Combine(directory, "state.json"), logger),
                                                   queue,
                                                   new DNSVerifier(new StubDnsClient(), logger),
                                                   new DmarcReportingOptions("Hermod conformance", "DMARC Reports <dmarc-reports@mx.hermod.test>",
                                                                             "dmarc-reports@mx.hermod.test", "mx.hermod.test", TimeSpan.FromDays(1), EnableForensic: true),
                                                   logger);

            var processor = new QueueProcessor(queue, ClientFor(server),
                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 }, logger);

            try
            {

                await reporter.SendForensicAsync(new DmarcEvaluation("policy.test", "policy.test", "none", null, "none", 100, false, false,
                                                                     null, "mailto:ruf@policy.test", null,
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

                Assert.That(script.Transactions.Count(transaction => transaction.RcptToLines.Any(rcpt => rcpt.Contains("ruf@policy.test"))),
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
