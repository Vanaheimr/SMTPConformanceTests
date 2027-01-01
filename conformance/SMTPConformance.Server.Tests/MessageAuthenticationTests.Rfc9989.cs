using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 9989, DMARC since May 2026, on the wire: what the server does with a message that fails
    /// under p=reject, and the policy it names in Authentication-Results.
    /// </summary>
    public sealed partial class MessageAuthenticationTests
    {

        #region V-50: p=reject alone refuses no message

        [Test(Description = "RFC 9989 §7.4: \"Mail Receivers MUST NOT reject incoming messages solely on the basis of a \"p=reject\" policy by the sending domain\", and \"In the absence of other knowledge and analysis, Mail Receivers MUST treat such failing mail as if the policy were \"p=quarantine\" rather than \"p=reject\"\" - a server with nothing else against the message takes it and marks it")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-50")]
        public async Task A_message_is_not_refused_for_p_reject_alone()
        {

            Publish("onlypolicy.author.test", Dmarc: "v=DMARC1; p=reject");

            var (final, stored, explanation) = await DeliverFailing("onlypolicy.author.test");

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            Assert.Multiple(() => {
                Assert.That(stored?.Raw,                                            Does.Contain("X-DMARC-Quarantine: true"),  explanation);
                Assert.That(Says(AuthenticationResults(stored), "dmarc=fail"),       Is.True,                                   AuthenticationResults(stored));
            });

        }


        [Test(Description = "RFC 9989 §7.4 has the policy as \"part of their disposition decision, along with other knowledge and analysis\": an SPF record of the domain that says -all is such knowledge, and the message is refused as before (RFC 7208 §8.4) - a guard for V-50")]
        [Property("Finding", "V-50")]
        public async Task A_message_that_SPF_disowns_is_refused_as_before()
        {

            Publish("disowned.author.test", Spf: "v=spf1 -all", Dmarc: "v=DMARC1; p=reject");

            var (final, _, explanation) = await DeliverFailing("disowned.author.test");

            Assert.That(final?.Class, Is.EqualTo(5), explanation);

        }


        [Test(Description = "RFC 9989 §5.4: \"discovered policies of \"p=none\" MUST NOT modify existing mail handling processes\" - a guard for V-50")]
        [Property("Finding", "V-50")]
        public async Task A_message_failing_under_p_none_is_neither_refused_nor_marked()
        {

            Publish("monitoring.author.test", Dmarc: "v=DMARC1; p=none");

            var (final, stored, explanation) = await DeliverFailing("monitoring.author.test");

            Assert.That(final?.Code, Is.EqualTo(250), explanation);
            Assert.That(stored?.Raw, Does.Not.Contain("X-DMARC-Quarantine"), explanation);

        }

        #endregion

        #region V-51: the policy in Authentication-Results

        [TestCase("v=DMARC1; p=none",                "none",        TestName = "Authentication-Results names the evaluated policy: p=none")]
        [TestCase("v=DMARC1; p=quarantine",          "quarantine",  TestName = "Authentication-Results names the evaluated policy: p=quarantine")]
        [TestCase("v=DMARC1; p=quarantine; t=y",     "none",        TestName = "Authentication-Results names the evaluated policy: p=quarantine, in test mode")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-51")]
        [Description("RFC 9989 §9.1 registers for the method dmarc the property policy.dmarc, \"The evaluated DMARC policy applied / to be applied after policy options have been processed. Must be \"none\", \"quarantine\", or \"reject\"\". No requirement to write it: without it, what reads the field finds the policy only in a comment, \"(p=quarantine)\"")]
        public async Task Authentication_Results_names_the_evaluated_policy(String Record, String Policy)
        {

            var domain = $"p{Record.Length}.author.test";
            Publish(domain, Dmarc: Record);

            var (final, stored, explanation) = await DeliverFailing(domain);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);
            Assert.That(Says(AuthenticationResults(stored), $"policy.dmarc={Policy}"), Is.True, AuthenticationResults(stored));

        }


        [Test(Description = "RFC 9989 §9.1, §9.2: without a DMARC record the result is none, and there is no policy to name - a guard for V-51")]
        [Property("Finding", "V-51")]
        public async Task Authentication_Results_names_no_policy_where_there_is_none()
        {

            var (final, stored, explanation) = await DeliverFailing("norecord.author.test");
            var results = AuthenticationResults(stored);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            Assert.Multiple(() => {
                Assert.That(Says(results, "dmarc=none"),  Is.True,                           results);
                Assert.That(results,                      Does.Not.Contain("policy.dmarc"),  results);
            });

        }

        #endregion

    }

}
