using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A DMARC record that has a tag twice. RFC 9989 §4.7: "DMARC Policy Records follow the extensible
    /// "tag-value" syntax for DNS-based key records defined in DKIM [RFC6376]", whose §3.2 has no such record.
    /// </summary>
    public sealed partial class DmarcPolicyTests
    {

        #region V-55: a tag that is there twice

        [TestCase("v=DMARC1; p=none; p=reject",        TestName = "A DMARC record with a tag twice asks for nothing: p=none; p=reject")]
        [TestCase("v=DMARC1; p=quarantine; p=reject",  TestName = "A DMARC record with a tag twice asks for nothing: p=quarantine; p=reject")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-55")]
        [Description("RFC 6376 §3.2: \"Tags with duplicate names MUST NOT occur within a single tag-list; if a tag name does occur more than once, the entire tag-list is invalid\"; RFC 9989 §4.7 has DMARC records follow that syntax - of two policies the record asks for neither, and the stronger one is not applied because it is written last")]
        public async Task A_record_with_a_tag_twice_asks_for_nothing(String Record)
        {

            var result = await Verify(Dmarc((Author, Record)), Message());

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                                           Is.Not.EqualTo(DmarcResult.Fail),       Explain(result));
                Assert.That(result.DmarcDetail?.Disposition ?? DmarcDisposition.None,  Is.EqualTo(DmarcDisposition.None),   Explain(result));
            });

        }


        [Test(Description = "RFC 9989 §4.7: a record with every tag once is the policy - a guard for V-55")]
        [Property("Finding", "V-55")]
        public async Task A_record_with_every_tag_once_is_the_policy()
        {

            var result = await Verify(Dmarc((Author, "v=DMARC1; p=reject; sp=none; adkim=s")), Message());

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.EqualTo(DmarcResult.Fail),         Explain(result));
                Assert.That(result.DmarcDetail?.Disposition,  Is.EqualTo(DmarcDisposition.Reject),  Explain(result));
            });

        }

        #endregion

    }

}
