using NUnit.Framework;
using SMTPConformance.Core;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using static SMTPConformance.MessageFormat.Tests.EMailCultureTests;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// RFC 2919 §6: "There is only one operation defined for list identifiers, that of case
    /// insensitive equality (See Section 3.4.7., CASE INDEPENDENCE [RFC822])" - "The comparison
    /// operation MUST ignore any part of the List-Id header outside of the angle brackets". What
    /// <see cref="ListId"/> takes for one list: ==, Equals, CompareTo and the hash code.
    /// </summary>
    [TestFixture]
    public sealed class ListIdEqualityTests
    {

        #region Setup

        /// <summary>
        /// How the two List-Id field values compare, under the given culture.
        /// </summary>
        private static (Boolean Operator, Boolean Equal, Boolean CompareToZero, Boolean SameHash, Int32 InASet) Compare(String Culture, String A, String B)

            => Under(Culture, () => {
                   var a = ListId.Parse(A)!;
                   var b = ListId.Parse(B)!;
                   return (a == b, a.Equals(b), a.CompareTo(b) == 0, a.GetHashCode() == b.GetHashCode(), new HashSet<ListId>([ a, b ]).Count);
               });

        private static void AssertOneList(String Culture, String A, String B)
        {

            var (op, equal, compareToZero, sameHash, inASet) = Compare(Culture, A, B);

            Assert.Multiple(() => {
                Assert.That(op,            Is.True,         "==");
                Assert.That(equal,         Is.True,         "Equals");
                Assert.That(compareToZero, Is.True,         "CompareTo is 0");
                Assert.That(sameHash,      Is.True,         "one hash code");
                Assert.That(inASet,        Is.EqualTo(1),   "one entry in a HashSet");
            });

        }

        #endregion


        #region E-36: one list identifier in any case, with any name

        private static IEnumerable<TestCaseData> IdsInAnotherCase()
        {

            static TestCaseData Case(String Culture, String A, String B)
                => new TestCaseData(Culture, A, B).SetName($"{A} and {B} are one list under {(Culture.Length > 0 ? Culture : "the invariant culture")}")
                                                  .SetProperty("Finding", "E-36");

            yield return Case("",      "<dev.lists.example.org>",   "<Dev.Lists.EXAMPLE.org>");
            yield return Case("en-US", "<dev.lists.example.org>",   "<DEV.LISTS.EXAMPLE.ORG>");
            yield return Case("tr-TR", "<info.lists.example.org>",  "<INFO.LISTS.EXAMPLE.ORG>");

        }

        [TestCaseSource(nameof(IdsInAnotherCase))]
        [Description("RFC 2919 §6: \"There is only one operation defined for list identifiers, that of case insensitive equality\" - two List-Id fields whose identifiers differ in case alone are one list: ==, Equals, CompareTo 0, one hash code, under every culture")]
        public void List_identifiers_differing_in_case_are_one_list(String Culture, String A, String B)
        {
            AssertOneList(Culture, A, B);
        }

        private static IEnumerable<TestCaseData> IdsWithOtherNames()
        {

            static TestCaseData Case(String A, String B)
                => new TestCaseData(A, B).SetName($"\"{A}\" and \"{B}\" are one list")
                                         .SetProperty("Finding", "E-36");

            yield return Case("Hermod developers <dev.lists.example.org>", "<dev.lists.example.org>");
            yield return Case("Hermod developers <dev.lists.example.org>", "\"Developers of Hermod\" <dev.lists.example.org>");

        }

        [TestCaseSource(nameof(IdsWithOtherNames))]
        [Description("RFC 2919 §6: \"The comparison operation MUST ignore any part of the List-Id header outside of the angle brackets, the MUA MAY choose to inform the user if the descriptive name of a mailing list changes\" - two List-Id fields with one identifier and another name, or none, are one list")]
        public void The_name_outside_the_angle_brackets_is_not_compared(String A, String B)
        {
            AssertOneList("", A, B);
        }

        [TestCase("")]
        [TestCase("de-DE")]
        [TestCase("tr-TR")]
        [Description("RFC 2919 §6 - a List-Id is one list with itself, and two identifiers that differ in more than case are two lists (a guard for E-36)")]
        [Property("Finding", "E-36")]
        public void One_list_is_one_list_and_two_are_two(String Culture)
        {

            var same  = Compare(Culture, "Hermod developers <dev.lists.example.org>", "Hermod developers <dev.lists.example.org>");
            var other = Compare(Culture, "<dev.lists.example.org>",                   "<users.lists.example.org>");

            Assert.Multiple(() => {
                Assert.That(same,  Is.EqualTo((true,  true,  true, true, 1)));
                Assert.That(other.Operator,      Is.False);
                Assert.That(other.Equal,         Is.False);
                Assert.That(other.CompareToZero, Is.False);
                Assert.That(other.InASet,        Is.EqualTo(2));
            });

        }

        #endregion

    }

}
