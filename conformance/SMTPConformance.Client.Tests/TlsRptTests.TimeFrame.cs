using System.Globalization;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests;

/// <summary>
/// The time frame of a TLS report (RFC 8460 §4.1): "The report SHOULD cover a full day, from
/// 00:00-24:00 UTC." The sessions are recorded now; whatever report the service sends for them
/// covers whole UTC days, none of them a day that is not over yet.
/// </summary>
public sealed partial class TlsRptTests
{

    #region T-12: a full UTC day

    [Test(Description = "RFC 8460 §4.1: \"The report SHOULD cover a full day, from 00:00-24:00 UTC.\" - §4.4: \"The report should be for a full UTC day, 00:00-24:00.\" - every report sent begins at 00:00 UTC and ends at 24:00 UTC of a day that is over")]
    [Category(TestCategories.KnownIssue)]
    [Property("Finding", "T-12")]
    public async Task A_TLS_report_covers_full_UTC_days()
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
                var span  = $"{range.GetProperty("start-datetime").GetString()} .. {range.GetProperty("end-datetime").GetString()}";

                Assert.That(start.UtcDateTime.TimeOfDay,          Is.EqualTo(TimeSpan.Zero),         $"begins at 00:00 UTC: {span}");
                Assert.That(end.UtcDateTime.TimeOfDay,            Is.EqualTo(TimeSpan.Zero),         $"ends at 24:00 UTC: {span}");
                Assert.That(end - start,                          Is.GreaterThan(TimeSpan.Zero),     $"a day at least: {span}");
                Assert.That(end,                                  Is.LessThanOrEqualTo(now),         $"a day that is over: {span}");

            }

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
