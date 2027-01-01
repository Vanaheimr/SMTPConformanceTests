using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The domain of a From field as RFC 5322 writes it: domain = dot-atom, and dot-atom-text is of atext - "_",
    /// "!", "/", "-" at either end of a label among it. A host is not named like that (RFC 5321 §4.1.2), and the
    /// DNS has names like that all the same: the message is a valid one, and its author domain is under the policy
    /// of the organization whose name it ends in.
    /// </summary>
    public sealed partial class DmarcPolicyTests
    {

        #region V-57: a From domain no host is named by

        [TestCase("x_y." + Author,   TestName = "An author domain of any dot-atom is under the policy: x_y.author.test")]
        [TestCase("_x."  + Author,   TestName = "An author domain of any dot-atom is under the policy: _x.author.test")]
        [TestCase("-x."  + Author,   TestName = "An author domain of any dot-atom is under the policy: -x.author.test")]
        [TestCase("x!y." + Author,   TestName = "An author domain of any dot-atom is under the policy: x!y.author.test")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-57")]
        [Description("RFC 5322 §3.4.1: domain = dot-atom / domain-literal / obs-domain, §3.2.3: atext holds \"_\", \"-\", \"!\" - the message is valid, and RFC 9989 §4.10.1 looks for the record of its author domain, then of the domains above it. Somebody else's mail from ceo@x_y.author.test is no less from author.test, which asks for it to be rejected, than that from ceo@xy.author.test")]
        public async Task An_author_domain_of_any_dot_atom_is_under_the_policy(String Domain)
        {

            var result = await Verify(Dmarc((Author, "v=DMARC1; p=reject")), Message(Domain));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.EqualTo(DmarcResult.Fail),         Explain(result));
                Assert.That(result.DmarcDetail?.Disposition,  Is.EqualTo(DmarcDisposition.Reject),  Explain(result));
            });

        }


        [Test(Description = "RFC 9989 §4.10.1: the same of a host name below the domain - a guard for V-57")]
        [Property("Finding", "V-57")]
        public async Task An_author_domain_that_names_a_host_is_under_the_policy()
        {

            var result = await Verify(Dmarc((Author, "v=DMARC1; p=reject")), Message("xy." + Author));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.EqualTo(DmarcResult.Fail),         Explain(result));
                Assert.That(result.DmarcDetail?.Disposition,  Is.EqualTo(DmarcDisposition.Reject),  Explain(result));
            });

        }


        [Test(Description = "RFC 9989 §4.7: a domain under nobody's policy has none, however it is written - a guard for V-57")]
        [Property("Finding", "V-57")]
        public async Task An_author_domain_without_a_policy_has_none()
        {

            var result = await Verify(Dmarc((Author, "v=DMARC1; p=reject")), Message("x_y.unrelated.test"));

            Assert.That(result.Dmarc, Is.EqualTo(DmarcResult.None), Explain(result));

        }

        #endregion

    }

}
