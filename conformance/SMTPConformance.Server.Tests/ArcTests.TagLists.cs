using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// ARC sets whose fields are no tag-list, and an ARC-Message-Signature that covers an ARC-Seal:
    /// cases the ARC test suite of the authors of RFC 8617 expects to fail. The signatures are valid
    /// over what they sign.
    /// </summary>
    public sealed partial class ArcValidationTests
    {

        #region A-22: a tag-list that is none

        private static IEnumerable<TestCaseData> SetsOfNoTagList()
        {

            static TestCaseData Case(String Name, TestArcSealOptions Options)
                => new TestCaseData(Options).SetName($"An ARC set whose tag-list is none fails: {Name}").
                                             SetProperty("Finding", "A-22").
                                             SetCategory(TestCategories.KnownIssue);

            foreach (var (name, tags) in new[] { ("an empty tag-spec", ";"), ("a tag-spec without \"=\"", "; x"), ("a tag-name that is no name", "; _=1") })
            {
                yield return Case("the AS with "  + name, new TestArcSealOptions { SealTags = list => list.Replace("; s=", tags + "; s=") });
                yield return Case("the AMS with " + name, new TestArcSealOptions { AmsTags  = list => list.Replace("; s=", tags + "; s=") });
            }

        }

        [TestCaseSource(nameof(SetsOfNoTagList))]
        [Description("RFC 8617 §4.1.3: arc-as-info = instance [CFWS] \";\" tag-list, and §4.1.2 the same for the AMS - the tag-list of RFC 6376 §3.2: tag-spec *( \";\" tag-spec ) [ \";\" ], tag-spec = [FWS] tag-name [FWS] \"=\" [FWS] tag-value [FWS], tag-name = ALPHA *ALNUMPUNC; RFC 6376 §6.1.1: \"any inconsistency or unexpected values MUST cause the header field to be completely ignored\"")]
        public async Task An_ARC_set_whose_tag_list_is_none_fails(TestArcSealOptions Options)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), Options), marker, "fail");
        }


        private static IEnumerable<TestCaseData> SetsOfATagList()
        {

            static TestCaseData Case(String Name, TestArcSealOptions Options)
                => new TestCaseData(Options).SetName($"An ARC set whose tag-list is one passes: {Name}").
                                             SetProperty("Finding", "A-22");

            yield return Case("the AS with an unknown tag",   new TestArcSealOptions { SealTags = list => list.Replace("; s=", "; y_1=a=b; s=") });
            yield return Case("the AMS with an unknown tag",  new TestArcSealOptions { AmsTags  = list => list.Replace("; s=", "; y_1=; s=") });

        }

        [TestCaseSource(nameof(SetsOfATagList))]
        [Description("RFC 6376 §3.2: \"Unrecognized tags MUST be ignored\", and a tag-value may be empty; guards for A-22")]
        public async Task An_ARC_set_with_an_unknown_tag_passes(TestArcSealOptions Options)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), Options), marker, "pass");
        }

        #endregion

        #region A-23: an ARC-Message-Signature that covers an ARC-Seal

        [Test(Description = "RFC 8617 §4.1.2: \"ARC-related header fields (ARC-Authentication-Results, ARC-Message-Signature, and ARC-Seal) MUST NOT be included in the list of header fields covered by the signature of the AMS header field\" - a rule for the sealer; what a validator does with such a set the RFC does not say, and the ARC test suite has it fail. A second set whose AMS covers the ARC-Seal of the first")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-23")]
        public async Task An_AMS_that_covers_an_ARC_Seal_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions(), new TestArcSealOptions { SignedHeaders = [ "from", "to", "arc-seal", "subject", "date" ] }), marker, "fail");
        }


        [Test(Description = "RFC 8617 §4.1.2: the same MUST NOT - but the sealers of the drafts before it covered the ARC-Authentication-Results, and every set of the ARC test suite that is to pass does: a validator that is not stricter than the RFC leaves it a pass; a guard for A-23")]
        [Property("Finding", "A-23")]
        public async Task An_AMS_that_covers_an_ARC_Authentication_Results_field_still_passes()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions(), new TestArcSealOptions { SignedHeaders = [ "from", "to", "arc-authentication-results", "subject", "date" ] }), marker, "pass");
        }

        #endregion

    }

}
