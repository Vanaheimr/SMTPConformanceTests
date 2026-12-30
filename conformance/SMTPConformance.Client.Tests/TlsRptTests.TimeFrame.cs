using System.Globalization;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The time frame of a TLS report (RFC 8460 §4.1): "The report SHOULD cover a full day, from
    /// 00:00-24:00 UTC." The sessions of a day that is over - kept in the aggregator's state file
    /// since yesterday 00:00 UTC, as a restart finds them - are reported for that day, 00:00 to
    /// 24:00 UTC, not for a time frame that runs on into today.
    /// </summary>
    public sealed partial class TlsRptTests
    {

        #region T-12: a full UTC day

        [Test(Description = "RFC 8460 §4.1: \"The report SHOULD cover a full day, from 00:00-24:00 UTC.\" - §4.4: \"The report should be for a full UTC day, 00:00-24:00.\" - the sessions kept since yesterday 00:00 UTC are reported for yesterday, 00:00 to 24:00 UTC")]
        [Property("Finding", "T-12")]
        public async Task The_TLS_report_of_a_day_that_is_over_covers_that_full_UTC_day()
        {

            var yesterday = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);

            // Two sessions to policy.test under MTA-STS, kept in the state file of a window that
            // began yesterday at 00:00 UTC.
            using var reporter = new Reporter(State: """
                                                       {"policy.test":{"PolicyDomain":"policy.test","WindowBegin":"BEGIN",
                                                        "Policies":{"sts":{"PolicyType":"sts","PolicyString":[],"MxHosts":["mx.policy.test"],"Success":2,"Failures":{}}}}}
                                                       """.Replace("BEGIN", yesterday.ToString("O"))).Publish("policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test");

            await reporter.Service.GenerateAndSendAsync(CancellationToken.None);

            var report = Json(reporter.Queue.Queued.Single());
            var range  = report.GetProperty("date-range");
            var start  = DateTimeOffset.Parse(range.GetProperty("start-datetime").GetString()!, CultureInfo.InvariantCulture);
            var end    = DateTimeOffset.Parse(range.GetProperty("end-datetime").  GetString()!, CultureInfo.InvariantCulture);
            var span   = $"{range.GetProperty("start-datetime").GetString()} .. {range.GetProperty("end-datetime").GetString()}";

            Assert.Multiple(() => {
                Assert.That(report.GetProperty("policies")[0].GetProperty("summary").GetProperty("total-successful-session-count").GetInt64(),
                                                     Is.EqualTo(2),                        "the sessions kept");
                Assert.That(start,                   Is.EqualTo(yesterday),                $"begins at 00:00 UTC of yesterday: {span}");
                Assert.That(end,                     Is.EqualTo(yesterday.AddDays(1)),     $"ends at 24:00 UTC of yesterday: {span}");
            });

        }


        [Test(Description = "RFC 8460 §4.4 (a guard): the date-range of a report ends no later than the report is sent, and begins before it ends")]
        [Property("Finding", "T-12")]
        public async Task A_TLS_report_covers_no_time_to_come()
        {

            using var reporter = new Reporter().Publish("policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test");

            var queued = await reporter.Report();
            var now    = DateTimeOffset.UtcNow;

            Assert.Multiple(() => {

                foreach (var mail in queued)
                {

                    var range = Json(mail).GetProperty("date-range");
                    var start = DateTimeOffset.Parse(range.GetProperty("start-datetime").GetString()!, CultureInfo.InvariantCulture);
                    var end   = DateTimeOffset.Parse(range.GetProperty("end-datetime").  GetString()!, CultureInfo.InvariantCulture);

                    Assert.That(start, Is.LessThanOrEqualTo(end));
                    Assert.That(end,   Is.LessThanOrEqualTo(now));

                }

            });

        }

        #endregion

    }

}
