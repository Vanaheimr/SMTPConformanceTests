using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The reporting period of an aggregate report (RFC 7489 §7.2): "Report generators SHOULD,
    /// wherever possible, adhere to hour boundaries for the reporting period they are using." The
    /// messages of a period that is over - kept in the aggregator's state file since yesterday
    /// 00:00 UTC, as a restart finds them - are reported for a period that begins and ends on the
    /// hour, not for one that runs on to the minute the report is sent.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        #region R-20: the reporting period on hour boundaries

        [Test(Description = "RFC 7489 §7.2: \"Report generators SHOULD, wherever possible, adhere to hour boundaries for the reporting period they are using.\" - \"For example, starting a per-day report at 00:00; starting per-hour reports at 00:00, 01:00, 02:00; etc.\" - date_range begins and ends on the hour")]
        [Property("Finding", "R-20")]
        public async Task The_reporting_period_of_an_aggregate_report_is_on_hour_boundaries()
        {

            var yesterday = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);

            // Two messages from policy.test that passed, kept in the state file of a window that
            // began yesterday at 00:00 UTC.
            using var reporter = new Reporter(State: """
                                                       {"policy.test":{"PolicyDomain":"policy.test","Rua":"mailto:dmarc@policy.test","P":"reject","Pct":100,
                                                        "Adkim":"r","Aspf":"r","Fo":"0","WindowBegin":"BEGIN",
                                                        "Rows":{"r":{"SourceIp":"192.0.2.25","Disposition":"none","DkimAligned":"pass","SpfAligned":"pass",
                                                                     "HeaderFrom":"policy.test","DkimAuthDomain":"policy.test","DkimAuthResult":"pass",
                                                                     "SpfAuthDomain":"policy.test","SpfAuthResult":"pass","EnvelopeFrom":"policy.test",
                                                                     "SpfAuthScope":"mfrom","Count":2}}}}
                                                       """.Replace("BEGIN", yesterday.ToString("O")));

            await reporter.Service.GenerateAndSendAggregatesAsync(CancellationToken.None);

            var report = Xml(reporter.Queue.Queued.Single());
            var now    = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var begin  = Int64.Parse(Element(report, "report_metadata/date_range/begin")?.Value ?? "-1");
            var end    = Int64.Parse(Element(report, "report_metadata/date_range/end")?.  Value ?? "-1");
            var span   = $"{DateTimeOffset.FromUnixTimeSeconds(begin):u} .. {DateTimeOffset.FromUnixTimeSeconds(end):u}";

            Assert.Multiple(() => {
                Assert.That(Element(report, "record/row/count")?.Value,  Is.EqualTo("2"),            "the messages kept");
                Assert.That(begin % 3600,                                Is.Zero,                     $"begins on the hour: {span}");
                Assert.That(end   % 3600,                                Is.Zero,                     $"ends on the hour: {span}");
                Assert.That(end,                                         Is.GreaterThan(begin),       $"an hour at least: {span}");
                Assert.That(end,                                         Is.LessThanOrEqualTo(now),   $"a period that is over: {span}");
            });

        }


        [Test(Description = "RFC 7489 Appendix C (a guard): date_range ends no later than the report is sent, and begins no later than it ends")]
        [Property("Finding", "R-20")]
        public async Task The_reporting_period_of_an_aggregate_report_is_no_time_to_come()
        {

            using var reporter = new Reporter();

            var queued = await reporter.Aggregate(Evaluation(), Evaluation());
            var now    = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Assert.Multiple(() => {

                foreach (var mail in queued)
                {

                    var report = Xml(mail);
                    var begin  = Int64.Parse(Element(report, "report_metadata/date_range/begin")?.Value ?? "-1");
                    var end    = Int64.Parse(Element(report, "report_metadata/date_range/end")?.  Value ?? "-1");

                    Assert.That(begin, Is.LessThanOrEqualTo(end));
                    Assert.That(end,   Is.LessThanOrEqualTo(now));

                }

            });

        }

        #endregion

    }

}
