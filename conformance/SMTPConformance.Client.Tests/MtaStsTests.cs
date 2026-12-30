using System.Net;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Illias;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The Policy Host of a Policy Domain (RFC 8461 §3.2): answers
    /// https://mta-sts.&lt;domain&gt;/.well-known/mta-sts.txt as a test tells it, through the
    /// HTTP handler hook of <see cref="MtaStsResolver"/> and <see cref="SmtpOutboundConfig"/>.
    /// </summary>
    internal sealed class MtaStsPolicyHost(String PolicyDomain) : HttpMessageHandler
    {

        public const String EnforcePolicy = "version: STSv1\r\nmode: enforce\r\nmx: mail.{0}\r\nmx: *.mx.{0}\r\nmax_age: 604800\r\n";

        public volatile String  Policy        = String.Format(EnforcePolicy, PolicyDomain);

        /// <summary>
        /// The Content-Type header field, as it is sent - parameters and all; none when null.
        /// </summary>
        public volatile String? ContentType   = "text/plain";
        public HttpStatusCode   Status        = HttpStatusCode.OK;
        public Uri?             RedirectedTo;
        public Int32            Requests;

        public Uri PolicyUrl
            => new ($"https://mta-sts.{PolicyDomain}/.well-known/mta-sts.txt");

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage Request, CancellationToken CancellationToken)
        {

            Interlocked.Increment(ref Requests);

            if (Request.RequestUri != PolicyUrl)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = Request });

            // The policy in UTF-8, whatever the Content-Type says.
            var content  = new ByteArrayContent(Encoding.UTF8.GetBytes(Policy));
            if (ContentType is not null)
                content.Headers.TryAddWithoutValidation("Content-Type", ContentType);

            var response = new HttpResponseMessage(Status) { Content = content };

            if ((Int32) Status is >= 300 and < 400)
                response.Headers.Location = new Uri("https://elsewhere.test/policy.txt");

            // As a handler that follows redirects hands the answer back: from where it ended up.
            response.RequestMessage = RedirectedTo is not null
                                          ? new HttpRequestMessage(HttpMethod.Get, RedirectedTo)
                                          : Request;

            return Task.FromResult(response);

        }

        /// <summary>
        /// The _mta-sts TXT records of the Policy Domain (RFC 8461 §3.1).
        /// </summary>
        public static void Announce(StubDnsClient Dns, String PolicyDomain, params String[] Txt)
            => Dns.Answer($"_mta-sts.{PolicyDomain}", DNSResourceRecordTypes.TXT,
                          [.. Txt.Select(text => new TXT(DomainName.ParseLenient($"_mta-sts.{PolicyDomain}"), DNSQueryClasses.IN, TimeSpan.FromHours(1), text))]);

    }


    /// <summary>
    /// MTA-STS (RFC 8461) as Hermod's relay applies it: which MX hosts a policy allows, which TXT
    /// records and policies count, and how a policy is fetched and kept.
    /// </summary>
    [TestFixture]
    public sealed class MtaStsTests
    {

        private const String Domain = "outbound.test";

        private static async Task<MtaStsPolicy> PolicyFor(String[] Txt, MtaStsPolicyHost Host)
        {

            var dns = new StubDnsClient();
            MtaStsPolicyHost.Announce(dns, Domain, Txt);

            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), Host);
            return await resolver.GetPolicyAsync(Domain);

        }

        private static Task<MtaStsPolicy> PolicyFor(MtaStsPolicyHost Host)
            => PolicyFor([ "v=STSv1; id=20261004;" ], Host);


        #region M-1: MX host validation

        public static IEnumerable<TestCaseData> MxPatterns()
        {

            TestCaseData Case(String Pattern, String MxHost, Boolean Matches)
                => new TestCaseData(Pattern, MxHost, Matches).SetName($"mx: {Pattern} {(Matches ? "matches" : "does not match")} {MxHost}");

            yield return Case("*.example.com",     "mail.example.com",      true);
            yield return Case("*.example.com",     "MAIL.Example.COM",      true);
            yield return Case("mail.example.com",  "mail.example.com",      true);
            yield return Case("*.example.com",     "example.com",           false);
            yield return Case("*.example.com",     "foo.bar.example.com",   false);
            yield return Case("*.example.com",     "mailexample.com",       false);
            yield return Case("mail.example.com",  "mail.example.com.evil", false);

        }

        [TestCaseSource(nameof(MxPatterns))]
        [Description("RFC 8461 §4.1: \"the wildcard character '*' may only be used to match the entire left-most label in the presented identifier. Thus, the mx pattern '*.example.com' matches 'mail.example.com' but not 'example.com' or 'foo.bar.example.com'\"")]
        [Property("Finding", "M-1")]
        public void An_mx_pattern_matches_as_RFC_8461_says(String Pattern, String MxHost, Boolean Matches)
        {

            var policy = new MtaStsPolicy { Mode = MtaStsMode.Enforce, MxPatterns = [ Pattern ], MaxAge = TimeSpan.FromDays(7) };

            Assert.That(policy.MatchesMx(MxHost), Is.EqualTo(Matches));

        }

        #endregion

        #region M-2: the TXT record

        public static IEnumerable<TestCaseData> TxtRecords()
        {

            TestCaseData Case(String Name, MtaStsMode Mode, params String[] Txt)
                => new TestCaseData(Txt, Mode).SetName($"TXT: {Name}");

            yield return Case("a valid record",                     MtaStsMode.Enforce, "v=STSv1; id=20261004;");
            yield return Case("a record of another kind beside it", MtaStsMode.Enforce, "v=STSv1; id=20261004", "google-site-verification=abc");
            yield return Case("not beginning with v=STSv1",         MtaStsMode.None,    "id=20261004; v=STSv1;");
            yield return Case("another version",                    MtaStsMode.None,    "v=STSv10; id=20261004;");
            yield return Case("two records",                        MtaStsMode.None,    "v=STSv1; id=20261004;", "v=STSv1; id=20261005;");
            yield return Case("no id",                              MtaStsMode.None,    "v=STSv1;");
            yield return Case("an id with a dash",                  MtaStsMode.None,    "v=STSv1; id=2026-10-04;");

        }

        [TestCaseSource(nameof(TxtRecords))]
        [Description("RFC 8461 §3.1: records not beginning with \"v=STSv1;\" are discarded; \"If the number of resulting records is not one, or if the resulting record is syntactically invalid, senders MUST assume the recipient domain does not have an available MTA-STS Policy\"")]
        [Property("Finding", "M-2")]
        public async Task Only_one_valid_TXT_record_announces_a_policy(String[] Txt, MtaStsMode Mode)
        {
            Assert.That((await PolicyFor(Txt, new MtaStsPolicyHost(Domain))).Mode, Is.EqualTo(Mode));
        }

        #endregion

        #region M-3: the policy

        public static IEnumerable<TestCaseData> Policies()
        {

            TestCaseData Case(String Name, MtaStsMode Mode, String Policy)
                => new TestCaseData(Policy, Mode).SetName($"Policy: {Name}");

            yield return Case("LF line ends, an unknown field", MtaStsMode.Testing, "version: STSv1\nmode: testing\nmx: mail.outbound.test\nmax_age: 86400\nfoo: bar\n");
            yield return Case("mode none needs no mx",          MtaStsMode.None,    "version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n");
            yield return Case("a repeated field counts first",  MtaStsMode.Enforce, "version: STSv1\r\nmode: enforce\r\nmode: none\r\nmx: mail.outbound.test\r\nmax_age: 86400\r\n");
            yield return Case("no version",                     MtaStsMode.None,    "mode: enforce\r\nmx: mail.outbound.test\r\nmax_age: 86400\r\n");
            yield return Case("no max_age",                     MtaStsMode.None,    "version: STSv1\r\nmode: enforce\r\nmx: mail.outbound.test\r\n");
            yield return Case("enforce without mx",             MtaStsMode.None,    "version: STSv1\r\nmode: enforce\r\nmax_age: 86400\r\n");

        }

        [TestCaseSource(nameof(Policies))]
        [Description("RFC 8461 §3.2: version, mode and max_age \"required once\", mx \"required at least once, except when mode is 'none'\"; of a repeated field \"all entries except for the first SHALL be ignored\"; unknown fields are ignored")]
        [Property("Finding", "M-3")]
        public async Task Only_a_valid_policy_counts(String Policy, MtaStsMode Mode)
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { Policy = Policy })).Mode, Is.EqualTo(Mode));
        }


        [Test(Description = "RFC 8461 §3.2: \"senders SHOULD validate that the media type is 'text/plain'\"")]
        [Property("Finding", "M-3")]
        public async Task A_policy_that_is_not_text_plain_does_not_count()
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { ContentType = "text/html" })).Mode, Is.EqualTo(MtaStsMode.None));
        }


        [Test(Description = "RFC 8461 §3.2: max_age is at most 31557600 seconds")]
        [Property("Finding", "M-3")]
        public async Task A_max_age_above_a_year_is_a_year()
        {

            var host = new MtaStsPolicyHost(Domain);
            host.Policy = host.Policy.Replace("604800", "9999999999");

            Assert.That((await PolicyFor(host)).MaxAge, Is.EqualTo(TimeSpan.FromSeconds(31_557_600)));

        }

        #endregion

        #region M-4: redirects

        [Test(Description = "RFC 8461 §3.3: \"Policies fetched via HTTPS are only valid if the HTTP response code is 200 (OK). HTTP 3xx redirects MUST NOT be followed\" - a guard: a 301 itself")]
        [Property("Finding", "M-4")]
        public async Task A_redirect_is_not_a_policy()
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { Status = HttpStatusCode.MovedPermanently })).Mode, Is.EqualTo(MtaStsMode.None));
        }


        [Test(Description = "RFC 8461 §3.3: \"HTTP 3xx redirects MUST NOT be followed\" - a policy that a handler fetched by following one is not taken")]
        [Property("Finding", "M-4")]
        public async Task A_policy_reached_through_a_redirect_is_not_taken()
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { RedirectedTo = new Uri("https://elsewhere.test/policy.txt") })).Mode,
                        Is.EqualTo(MtaStsMode.None));
        }

        #endregion

        #region M-5: a new policy is looked for

        [Test(Description = "RFC 8461 §3, §5: a new id in the TXT record means a new policy - fetched then, not when the cached one's max_age has passed; the same id is not fetched again")]
        [Property("Finding", "M-5")]
        public async Task A_new_policy_id_fetches_the_new_policy()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain);
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261004;");
            var first = await resolver.GetPolicyAsync(Domain);
            var again = await resolver.GetPolicyAsync(Domain);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261005;");
            host.Policy = "version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n";
            var updated = await resolver.GetPolicyAsync(Domain);

            Assert.Multiple(() => {
                Assert.That(first.Mode,     Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(again.Mode,     Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(updated.Mode,   Is.EqualTo(MtaStsMode.None), "the policy of id 20261005");
                Assert.That(host.Requests,  Is.EqualTo(2),               "the same id is not fetched twice");
            });

        }


        [Test(Description = "RFC 8461 §3.3: \"if no 'live' policy can be discovered via DNS or fetched via HTTPS, but a valid (non-expired) policy exists in the sender's cache, the sender MUST apply that cached policy\"")]
        [Property("Finding", "M-5")]
        public async Task The_cached_policy_applies_when_no_live_one_can_be_had()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain);
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261004;");
            await resolver.GetPolicyAsync(Domain);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261005;");
            host.Status = HttpStatusCode.InternalServerError;
            var fetchFails = await resolver.GetPolicyAsync(Domain);

            MtaStsPolicyHost.Announce(dns, Domain);
            var noTxt = await resolver.GetPolicyAsync(Domain);

            Assert.Multiple(() => {
                Assert.That(fetchFails.Mode, Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(noTxt.Mode,      Is.EqualTo(MtaStsMode.Enforce));
            });

        }

        #endregion

        #region M-7: a policy that could not be fetched

        [TestCase(500, TestName = "A policy host that answered 500 is not asked again at once for the same id")]
        [TestCase(404, TestName = "A policy host that answered 404 is not asked again at once for the same id")]
        [Description("RFC 8461 §3.3: \"In the case where the HTTPS GET fails, implementers SHOULD limit further attempts to a period of five minutes or longer per version ID, to avoid overwhelming resource-constrained recipients with cascading failures\" - three deliveries in a row")]
        [Property("Finding", "M-7")]
        public async Task A_policy_that_could_not_be_fetched_is_not_fetched_again_at_once(Int32 Status)
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain) { Status = (HttpStatusCode) Status };
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261128;");

            for (var attempt = 0; attempt < 3; attempt++)
                Assert.That((await resolver.GetPolicyAsync(Domain)).Mode, Is.EqualTo(MtaStsMode.None));

            Assert.That(host.Requests, Is.EqualTo(1), "one GET for id 20261128 within five minutes");

        }


        [Test(Description = "RFC 8461 §3.3: the limit is \"per version ID\" - after a GET that failed, a new id in the TXT record is a new policy, fetched at once; a guard for M-7")]
        [Property("Finding", "M-7")]
        public async Task After_a_fetch_that_failed_a_new_policy_id_is_fetched_at_once()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain) { Status = HttpStatusCode.InternalServerError };
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261128;");
            var failed  = await resolver.GetPolicyAsync(Domain);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261129;");
            host.Status = HttpStatusCode.OK;
            var fetched = await resolver.GetPolicyAsync(Domain);

            Assert.Multiple(() => {
                Assert.That(failed.Mode,    Is.EqualTo(MtaStsMode.None));
                Assert.That(fetched.Mode,   Is.EqualTo(MtaStsMode.Enforce), "the policy of id 20261129");
                Assert.That(host.Requests,  Is.EqualTo(2));
            });

        }

        #endregion

        #region M-9: a cached policy is refreshed before it expires

        /// <summary>
        /// The clock of Hermod moved forward, for as long as the result is not disposed.
        /// </summary>
        private sealed class Later : IDisposable
        {

            private readonly TimeSpan by;

            public Later(TimeSpan By)
            {
                by = By;
                Timestamp.TravelForwardInTime(By);
            }

            public void Dispose()
                => Timestamp.TravelBackInTime(by);

        }

        /// <summary>
        /// Until the policy host was asked <paramref name="Requests"/> times, or two seconds have
        /// passed - a refresh may go on in the background.
        /// </summary>
        private static async Task AskedAtMost(MtaStsPolicyHost Host, Int32 Requests)
        {
            for (var waited = 0; Volatile.Read(ref Host.Requests) < Requests && waited < 2_000; waited += 50)
                await Task.Delay(50);
        }


        [Test(Description = "RFC 8461 §3.3: \"MTAs SHOULD proactively refresh cached policies before they expire; a suggested refresh frequency is once per day\"; §10.2: \"implementers SHOULD NOT wait until a cached policy has expired before checking for an update\", \"regardless of the state of the \"_mta-sts\" TXT record\" - a policy of max_age one week, the same id two days later")]
        [NonParallelizable]
        [Property("Finding", "M-9")]
        public async Task A_cached_policy_is_refreshed_before_it_expires()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain);
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261204;");
            await resolver.GetPolicyAsync(Domain);

            using (new Later(TimeSpan.FromDays(2)))
            {
                await resolver.GetPolicyAsync(Domain);
                await AskedAtMost(host, 2);
            }

            Assert.That(host.Requests, Is.EqualTo(2), "the policy fetched again two days after it was fetched first");

        }


        [Test(Description = "RFC 8461 §10.2: \"Because this attack is also possible upon refresh of a cached policy, implementers SHOULD NOT wait until a cached policy has expired before checking for an update; if senders attempt to refresh the cache regularly ... an attacker would have to foil policy discovery consistently over the lifetime of a cached policy to prevent a successful refresh\" - a policy of max_age one week, the policy host fails from the third day on: on the eighth day the policy refreshed on the second still applies")]
        [NonParallelizable]
        [Property("Finding", "M-9")]
        public async Task A_refreshed_policy_outlives_a_policy_host_that_fails_afterwards()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain);
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261204;");
            await resolver.GetPolicyAsync(Domain);

            MtaStsPolicy eighthDay;

            using (new Later(TimeSpan.FromDays(2)))
            {

                await resolver.GetPolicyAsync(Domain);
                await AskedAtMost(host, 2);

                host.Status = HttpStatusCode.InternalServerError;

                using (new Later(TimeSpan.FromDays(6)))
                    eighthDay = await resolver.GetPolicyAsync(Domain);

            }

            Assert.That(eighthDay.Mode, Is.EqualTo(MtaStsMode.Enforce), $"the policy of the second day, fetched {host.Requests} time(s) in all");

        }


        [Test(Description = "RFC 8461 §3.3: \"if no 'live' policy can be ... fetched via HTTPS, but a valid (non-expired) policy exists in the sender's cache, the sender MUST apply that cached policy\" - a refresh that fails leaves the cached policy in force; a guard for M-9")]
        [NonParallelizable]
        [Property("Finding", "M-9")]
        public async Task A_refresh_that_fails_leaves_the_cached_policy_in_force()
        {

            var dns  = new StubDnsClient();
            var host = new MtaStsPolicyHost(Domain);
            using var resolver = new MtaStsResolver(dns, new CapturingLogger(), host);

            MtaStsPolicyHost.Announce(dns, Domain, "v=STSv1; id=20261204;");
            await resolver.GetPolicyAsync(Domain);

            host.Status = HttpStatusCode.InternalServerError;

            MtaStsPolicy thirdDay;

            using (new Later(TimeSpan.FromDays(2)))
            {
                await resolver.GetPolicyAsync(Domain);
                await AskedAtMost(host, 2);
                thirdDay = await resolver.GetPolicyAsync(Domain);
            }

            Assert.That(thirdDay.Mode, Is.EqualTo(MtaStsMode.Enforce));

        }

        #endregion

        #region M-10, M-11: the media type of the policy

        [Test(Description = "RFC 8461 §3.2: \"senders SHOULD validate that the media type is \"text/plain\" to guard against cases where web servers allow untrusted users to host non-text content\" - an answer without a Content-Type is of no media type the sender knows, and not text/plain (RFC 9110 §8.3: the recipient \"MAY either assume a media type of \"application/octet-stream\" ... or examine the data to determine its type\")")]
        [Property("Finding", "M-10")]
        public async Task A_policy_without_a_media_type_does_not_count()
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { ContentType = null })).Mode, Is.EqualTo(MtaStsMode.None));
        }


        public static IEnumerable<TestCaseData> MediaTypeParameters()
        {

            TestCaseData Case(String ContentType, String What, Boolean Finding)
            {
                return new TestCaseData(ContentType).SetName($"A policy of {ContentType} counts: {What}{(Finding ? "" : " (a guard for M-11)")}")
                                                    .SetProperty("Finding", "M-11");
            }

            yield return Case("text/plain; charset=utf-16",       "a charset the policy is not in",     true);
            yield return Case("text/plain; charset=x-unknown",    "a charset no one knows",             true);
            yield return Case("text/plain; charset=utf-8",        "charset=utf-8",                      false);
            yield return Case("text/plain; charset=us-ascii",     "charset=us-ascii",                   false);
            yield return Case("text/plain; charset=iso-8859-1",   "a charset that agrees with ASCII",   false);
            yield return Case("text/plain; format=flowed",        "another parameter",                  false);
            yield return Case("Text/Plain",                       "the media type in other capitals",   false);

        }

        [TestCaseSource(nameof(MediaTypeParameters))]
        [Description("RFC 8461 §3.2: \"All parameters other than charset=utf-8 or charset=us-ascii are ignored. Additional \"Content-Type\" parameters are also ignored.\" - the policy, ASCII as its grammar has it, is read whatever the charset parameter says")]
        public async Task A_policy_of_text_plain_counts_whatever_its_parameters(String ContentType)
        {
            Assert.That((await PolicyFor(new MtaStsPolicyHost(Domain) { ContentType = ContentType })).Mode, Is.EqualTo(MtaStsMode.Enforce));
        }

        #endregion

    }

}
