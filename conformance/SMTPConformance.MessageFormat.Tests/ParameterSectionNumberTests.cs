using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The section numbers of RFC 2231 §3 parameter continuations: section := initial-section /
    /// other-sections, initial-section := "*0", other-sections := "*" ("1" / ... / "9") *DIGIT -
    /// "Decimal values are used and neither leading zeroes nor gaps in the sequence are allowed".
    /// A name with "*01", "*00", "*+1" or "*-0" after it names no section.
    /// </summary>
    [TestFixture]
    public sealed class ParameterSectionNumberTests
    {

        private static String? ParameterOf(String Value, String Name)
            => MimeContentType.Parse(Value, MimeContentType.TextPlain).Parameters.TryGetValue(Name, out var value) ? value : null;


        #region E-38: section numbers with a leading zero or a sign

        public static IEnumerable<TestCaseData> SectionNumbersOutsideTheGrammar()
        {

            static TestCaseData Case(String Value, String Name, String Expected, String What)
                => new TestCaseData(Value, Name, Expected).SetName($"A section number outside the grammar names no section: {What}")
                                                          .SetProperty("Finding", "E-38");

            yield return Case("application/x-stuff; title*0=\"a\"; title*01=\"b\"",                                   "title",    "a",          "*01 after *0, a leading zero");
            yield return Case("application/x-stuff; title*0=\"a\"; title*+1=\"b\"",                                   "title",    "a",          "*+1 after *0, a sign");
            yield return Case("application/octet-stream; filename*0=\"report.pdf\"; filename*00=\"evil.exe\"",        "filename", "report.pdf", "*00 after *0, a second section 0");
            yield return Case("application/octet-stream; filename*0=\"report.pdf\"; filename*-0=\"evil.exe\"",        "filename", "report.pdf", "*-0 after *0, a minus zero");

        }

        [TestCaseSource(nameof(SectionNumbersOutsideTheGrammar))]
        [Description("RFC 2231 §3: \"The asterisk character (\"*\") followed by a decimal count is employed to indicate that multiple parameters are being used to encapsulate a single parameter value. The count starts at 0 and increments by 1 for each subsequent section of the parameter value. Decimal values are used and neither leading zeroes nor gaps in the sequence are allowed\"; initial-section := \"*0\", other-sections := \"*\" (\"1\" / ... / \"9\") *DIGIT - a name with *01, *00, *+1 or *-0 is no section of the value, and does not add to it or take the place of *0")]
        public void A_section_number_outside_the_grammar_names_no_section(String Value, String Name, String Expected)
        {

            Assert.That(ParameterOf(Value, Name), Is.EqualTo(Expected));

        }


        public static IEnumerable<TestCaseData> SectionNumbersAsTheGrammarHasThem()
        {

            static TestCaseData Case(String Value, String Name, String Expected, String What)
                => new TestCaseData(Value, Name, Expected).SetName($"Sections numbered as the grammar has them are joined: {What} (a guard for E-38)")
                                                          .SetProperty("Finding", "E-38");

            yield return Case("application/x-stuff; title*0=\"a\"; title*1=\"b\"",                                    "title", "ab",          "*0 and *1");
            yield return Case("application/x-stuff; " + String.Join("; ", Enumerable.Range(0, 11).Select(i => $"title*{i}=\"{(Char) ('a' + i)}\"")),
                                                                                                                      "title", "abcdefghijk", "*0 to *10");
            yield return Case("application/x-stuff; title*1=\"b\"; title*0=\"a\"",                                    "title", "ab",          "*1 before *0");

        }

        [TestCaseSource(nameof(SectionNumbersAsTheGrammarHasThem))]
        [Description("RFC 2231 §3: \"The original parameter value is recovered by concatenating the various sections of the parameter, in order\" - *0, *1, ..., *10 are joined, whatever order they are written in")]
        public void Sections_numbered_as_the_grammar_has_them_are_joined(String Value, String Name, String Expected)
        {

            Assert.That(ParameterOf(Value, Name), Is.EqualTo(Expected));

        }

        #endregion

    }

}
