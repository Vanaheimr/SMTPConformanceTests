using System.Net;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The address of the client in an aggregate report (RFC 9990 §3.1.1.8, source_ip). The address
    /// of a TCP connection over a link-local IPv6 address has a zone - "fe80::1%3", and the 3 is the
    /// number of an interface of this host: it means nothing to anybody else, and the address that
    /// RFC 9990 asks for has none.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        #region R-36: an address without the zone of this host

        [TestCase("fe80::1%3",                 "fe80::1", Category = TestCategories.KnownIssue, TestName = "The source_ip of an aggregate report is an address: a link-local one with a zone")]
        [TestCase("fe80::1",                   "fe80::1",                                       TestName = "The source_ip of an aggregate report is an address: a link-local one without")]
        [TestCase("2001:db8::25",              "2001:db8::25",                                  TestName = "The source_ip of an aggregate report is an address: IPv6")]
        [TestCase("192.0.2.25",                "192.0.2.25",                                    TestName = "The source_ip of an aggregate report is an address: IPv4")]
        [Property("Finding", "R-36")]
        [Description("RFC 9990 §3.1.1.8: source_ip is \"The connecting IP address. IPv4address or IPv6address as defined in Section 3.2.2 of [RFC3986]\" - and no IPv6address of RFC 3986 has a zone in it")]
        public async Task The_source_ip_of_an_aggregate_report_is_an_address(String Client, String Expected)
        {

            using var reporter = new Reporter();

            reporter.Service.RecordInbound(Evaluation(), IPAddress.Parse(Client));
            await reporter.Service.GenerateAndSendAggregatesAsync(CancellationToken.None);

            var report = Xml(reporter.Queue.Queued.Single());

            Assert.That(Element(report, "record/row/source_ip")?.Value, Is.EqualTo(Expected), report.ToString());

        }

        #endregion

    }

}
