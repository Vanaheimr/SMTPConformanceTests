using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Auth.Tests
{

    /// <summary>
    /// SASLprep (RFC 4013), the stringprep profile (RFC 3454) that SCRAM's Normalize(str)
    /// applies to a password (RFC 5802 §2.2): Hermod's <see cref="SaslPrep.Prepare"/> on the
    /// examples of RFC 4013 §3 and on the bidirectional rule of RFC 3454 §6. The expected
    /// values are those of the tables of RFC 3454, which are Unicode 3.2; they were checked
    /// against Python's stringprep module, which is made of the same tables.
    /// </summary>
    [TestFixture]
    public sealed class SaslPrepTests
    {

        #region RFC 4013 §3: the examples

        [TestCase("I­X",  "IX",    TestName = "RFC 4013 §3 example 1: SOFT HYPHEN mapped to nothing")]
        [TestCase("user",      "user",  TestName = "RFC 4013 §3 example 2: no transformation")]
        [TestCase("USER",      "USER",  TestName = "RFC 4013 §3 example 3: case preserved, will not match #2")]
        [TestCase("ª",    "a",     TestName = "RFC 4013 §3 example 4: output is NFKC, input in ISO 8859-1")]
        [TestCase("Ⅸ",    "IX",    TestName = "RFC 4013 §3 example 5: output is NFKC, will match #1")]
        [TestCase("\u0007",    null,    TestName = "RFC 4013 §3 example 6: Error - prohibited character")]
        [TestCase("ا1", null, TestName = "RFC 4013 §3 example 7: Error - bidirectional check")]
        [Test(Description = "RFC 4013 §3: \"The following table provides examples of how various character data is transformed by the SASLprep string preparation algorithm\" - guards for S-71")]
        [Property("Finding", "S-71")]
        public void SASLprep_does_with_the_examples_of_RFC_4013_what_RFC_4013_says(String Input, String? Output)
        {
            Assert.That(SaslPrep.Prepare(Input), Is.EqualTo(Output));
        }

        #endregion

        #region S-71: the bidirectional rule - LCat is the bidirectional category "L" of table D.2

        public static IEnumerable<TestCaseData> BidirectionalStrings()
        {

            TestCaseData Case(String Input, String? Output, String What)
                => new TestCaseData(Input, Output).
                       SetName($"SASLprep reads LCat as the bidirectional category L: {What}").
                       SetProperty("Finding", "S-71");

            // RFC 3454 §6, 2): "If a string contains any RandALCat character, the string MUST NOT
            // contain any LCat character" - and an LCat character is one of bidirectional category
            // "L", table D.2: digits, punctuation and signs of the scripts written left to right,
            // not their letters alone.
            yield return Case("א०א", null, "alef, DEVANAGARI DIGIT ZERO (L), alef is an error");
            yield return Case("ا๑ب", null, "alef, THAI DIGIT ONE (L), beh is an error");
            yield return Case("א։א", null, "alef, ARMENIAN FULL STOP (L), alef is an error");

            // ... and a character that is not of category "L" is no LCat character, even where it is
            // a letter: MODIFIER LETTER PRIME and CARON are "ON" in Unicode 3.2, not in table D.2.
            yield return Case("אʹא", "אʹא", "alef, MODIFIER LETTER PRIME (ON), alef is itself");
            yield return Case("اˇب", "اˇب", "alef, CARON (ON), beh is itself");

            // RFC 3454 §6: "requirement 3 ... allows strings such as <U+0627><U+0031><U+0628>
            // ("aleph 1 beh")"; a Latin letter is LCat.
            yield return Case("ا1ب", "ا1ب", "RFC 3454 §6: aleph 1 beh is itself (a guard for S-71)");
            yield return Case("אaא",      null,                 "alef, LATIN SMALL LETTER A (L), alef is an error (a guard for S-71)");
            yield return Case("אב",       "אב",       "alef, bet is itself (a guard for S-71)");

        }

        [TestCaseSource(nameof(BidirectionalStrings))]
        [Description("RFC 4013 §2.4: \"This profile specifies checking bidirectional strings as described in [StringPrep, Section 6]\"; RFC 3454 §6: \"an \"LCat character\" is a character that has Unicode bidirectional category \"L\"\", listed in table D.2, which is \"derived from [Unicode3.2]\"; \"If a string contains any RandALCat character, the string MUST NOT contain any LCat character\"")]
        public void SASLprep_reads_LCat_as_the_bidirectional_category_L(String Input, String? Output)
        {
            Assert.That(SaslPrep.Prepare(Input), Is.EqualTo(Output));
        }

        #endregion

        #region S-117: without ICU, in the globalization-invariant mode of .NET

        [TestCase(true,  Category = TestCategories.KnownIssue, TestName = "SASLprep normalizes: also where .NET has no ICU")]
        [TestCase(false,                                       TestName = "SASLprep normalizes: also in a process of its own (a guard)")]
        [Description("RFC 4013 §2.2: \"This profile specifies using Unicode normalization form KC\" - of every string, on every machine. String.Normalize does nothing to what is not ASCII when .NET runs without ICU, and says nothing of it: the tests of S-71, once more")]
        [Property("Finding", "S-117")]
        public async Task SASLprep_is_the_same_without_ICU(Boolean Invariant)
        {

            var result = await GlobalizationMode.RunTests(typeof(SaslPrepTests).Assembly, "FullyQualifiedName~SaslPrepTests&Finding=S-71", Invariant);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(result.Passed + result.Failed, Is.GreaterThan(10), result.Output);
                Assert.That(result.Failed,                 Is.Zero,            result.Output);
            }

        }

        #endregion

    }

}
