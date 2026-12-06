using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests;

/// <summary>
/// The reporting period of an aggregate report (RFC 7489 §7.2): "Report generators SHOULD,
/// wherever possible, adhere to hour boundaries for the reporting period they are using." The
/// messages are recorded now; whatever report the service sends for them begins and ends on
/// the hour, and ends no later than it is sent.
/// </summary>
public sealed partial class DmarcReportTests
{

    #region R-20: the reporting period on hour boundaries

    [Test(Description = "RFC 7489 §7.2: \"Report generators SHOULD, wherever possible, adhere to hour boundaries for the reporting period they are using.\" - \"For example, starting a per-day report at 00:00; starting per-hour reports at 00:00, 01:00, 02:00; etc.\" - date_range begins and ends on the hour")]
    [Category(TestCategories.KnownIssue)]
    [Property("Finding", "R-20")]
    public async Task The_reporting_period_of_an_aggregate_report_is_on_hour_boundaries()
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
                var span   = $"{DateTimeOffset.FromUnixTimeSeconds(begin):u} .. {DateTimeOffset.FromUnixTimeSeconds(end):u}";

                Assert.That(begin % 3600,  Is.Zero,                     $"begins on the hour: {span}");
                Assert.That(end   % 3600,  Is.Zero,                     $"ends on the hour: {span}");
                Assert.That(end,           Is.GreaterThan(begin),       $"an hour at least: {span}");
                Assert.That(end,           Is.LessThanOrEqualTo(now),   $"a period that is over: {span}");

            }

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
