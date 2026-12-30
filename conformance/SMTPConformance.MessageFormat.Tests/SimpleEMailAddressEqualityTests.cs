using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive", "Mailbox
    /// domains follow normal DNS rules and are hence not case sensitive" - what makes two
    /// <see cref="SimpleEMailAddress"/> the same mailbox, under every culture: ==, Equals, CompareTo
    /// and GetHashCode alike.
    /// </summary>
    [TestFixture]
    public sealed class SimpleEMailAddressEqualityTests
    {

        #region Setup

        private static (Boolean Operator, Boolean Equal, Boolean EqualObject, Int32 Compared) Compare(String A, String B)
        {
            var a = SimpleEMailAddress.Parse(A);
            var b = SimpleEMailAddress.Parse(B);
            return (a == b, a.Equals(b), a.Equals((Object) b), a.CompareTo(b));
        }

        #endregion


        #region E-35: the local-part with its case, the domain without

        [TestCase("Smith@example.com", "smith@example.com")]
        [TestCase("ALICE@example.com", "alice@example.com")]
        [Description("RFC 5321 §2.4: \"The local-part of a mailbox MUST BE treated as case sensitive. Therefore, SMTP implementations MUST take care to preserve the case of mailbox local-parts. In particular, for some hosts, the user \"smith\" is different from the user \"Smith\"\" - two addresses whose local-parts differ in case alone are two mailboxes: not ==, not Equals, and CompareTo is not 0")]
        [Property("Finding", "E-35")]
        public void Local_parts_differing_in_case_are_two_mailboxes(String A, String B)
        {

            var (op, equals, equalsObject, compared) = Compare(A, B);

            Assert.Multiple(() => {
                Assert.That(op,           Is.False, "==");
                Assert.That(equals,       Is.False, "Equals(SimpleEMailAddress)");
                Assert.That(equalsObject, Is.False, "Equals(Object)");
                Assert.That(compared,     Is.Not.Zero, "CompareTo");
            });

        }


        [TestCase("tr-TR")]
        [TestCase("az-Latn-AZ")]
        [Description("RFC 5321 §2.4: \"Mailbox domains follow normal DNS rules and are hence not case sensitive\" - bob@MAIL.EXAMPLE and bob@mail.example are one mailbox under the Turkish and the Azerbaijani culture, where the lower case of \"I\" is \"ı\", as under any other")]
        [Property("Finding", "E-35")]
        public void Domains_differing_in_case_are_one_mailbox_under_every_culture(String Culture)
        {

            var (op, equals, equalsObject, compared) = EMailCultureTests.Under(Culture, () => Compare("bob@MAIL.EXAMPLE", "bob@mail.example"));

            Assert.Multiple(() => {
                Assert.That(op,           Is.True, "==");
                Assert.That(equals,       Is.True, "Equals(SimpleEMailAddress)");
                Assert.That(equalsObject, Is.True, "Equals(Object)");
                Assert.That(compared,     Is.Zero, "CompareTo");
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"Mailbox domains follow normal DNS rules and are hence not case sensitive\" - one mailbox has one hash code, whatever the case of its domain: a HashSet holds bob@MAIL.EXAMPLE and bob@mail.example once")]
        [Property("Finding", "E-35")]
        public void One_mailbox_has_one_hash_code()
        {

            var a = SimpleEMailAddress.Parse("bob@MAIL.EXAMPLE");
            var b = SimpleEMailAddress.Parse("bob@mail.example");

            Assert.Multiple(() => {
                Assert.That(a.GetHashCode(),                                  Is.EqualTo(b.GetHashCode()));
                Assert.That(new HashSet<SimpleEMailAddress> { a, b }.Count,  Is.EqualTo(1));
            });

        }


        [TestCase("de-DE")]
        [TestCase("en-US")]
        [TestCase("")]
        [Description("RFC 5321 §2.4: a domain that differs in case alone is the same domain, and an address is the same mailbox as itself - ==, Equals and CompareTo under the German, the US English and the invariant culture (a guard for E-35)")]
        [Property("Finding", "E-35")]
        public void One_mailbox_is_equal_to_itself_and_to_its_domain_in_another_case(String Culture)
        {

            var (sameOp, sameEquals, _, sameCompared) = EMailCultureTests.Under(Culture, () => Compare("Smith@example.com", "Smith@example.com"));
            var (op,     equals,     _, compared)     = EMailCultureTests.Under(Culture, () => Compare("Smith@MAIL.EXAMPLE", "Smith@mail.example"));

            Assert.Multiple(() => {
                Assert.That(sameOp,       Is.True);
                Assert.That(sameEquals,   Is.True);
                Assert.That(sameCompared, Is.Zero);
                Assert.That(op,           Is.True);
                Assert.That(equals,       Is.True);
                Assert.That(compared,     Is.Zero);
            });

        }

        #endregion

        #region E-37: <, <=, > and >= as CompareTo and Equals have it

        /// <summary>
        /// What the four relational operators say of the two addresses, and CompareTo and ==,
        /// under the given culture.
        /// </summary>
        private static (Boolean Less, Boolean AtMost, Boolean Greater, Boolean AtLeast, Int32 Compared, Boolean Equal) Order(String Culture, String A, String B)

            => EMailCultureTests.Under(Culture, () => {
                   var a = SimpleEMailAddress.Parse(A);
                   var b = SimpleEMailAddress.Parse(B);
                   return (a < b, a <= b, a > b, a >= b, Math.Sign(a.CompareTo(b)), a == b);
               });

        private static IEnumerable<TestCaseData> OneMailboxInTwoCases()
        {

            static TestCaseData Case(String Culture)
                => new TestCaseData(Culture).SetName($"bob@MAIL.EXAMPLE is neither less nor greater than bob@mail.example under {(Culture.Length > 0 ? Culture : "the invariant culture")}")
                                            .SetProperty("Finding", "E-37");

            yield return Case("");
            yield return Case("en-US");
            yield return Case("de-DE");

        }

        [TestCaseSource(nameof(OneMailboxInTwoCases))]
        [Description("RFC 5321 §2.4: \"Mailbox domains follow normal DNS rules and are hence not case sensitive\" - bob@MAIL.EXAMPLE and bob@mail.example are one mailbox (==, CompareTo 0), so neither is less or greater than the other: < and > are false, <= and >= true")]
        public void One_mailbox_is_neither_less_nor_greater_than_itself(String Culture)
        {

            var (less, atMost, greater, atLeast, compared, equal) = Order(Culture, "bob@MAIL.EXAMPLE", "bob@mail.example");

            Assert.Multiple(() => {
                Assert.That(equal,    Is.True,  "==");
                Assert.That(compared, Is.Zero,  "CompareTo");
                Assert.That(less,     Is.False, "<");
                Assert.That(greater,  Is.False, ">");
                Assert.That(atMost,   Is.True,  "<=");
                Assert.That(atLeast,  Is.True,  ">=");
            });

        }

        private static IEnumerable<TestCaseData> TwoMailboxes()
        {

            static TestCaseData Case(String A, String B, String Why)
                => new TestCaseData(A, B).SetName($"{A.Replace("­", "(SHY)")} and {B} are ordered by <, <=, > and >= as CompareTo orders them - {Why}")
                                         .SetProperty("Finding", "E-37");

            yield return Case("Smith@example.com",      "smith@example.com", "local-parts in another case");
            yield return Case("bo­b@example.com",  "bob@example.com",   "a SOFT HYPHEN in the local-part");

        }

        [TestCaseSource(nameof(TwoMailboxes))]
        [Description("RFC 5321 §2.4: \"The local-part of a mailbox MUST BE treated as case sensitive\" - two mailboxes (not ==, CompareTo not 0) are one less and one greater than the other, and <, <=, > and >= say which as CompareTo does; neither is both at most and at least the other")]
        public void Two_mailboxes_are_ordered_by_the_operators_as_by_CompareTo(String A, String B)
        {

            var (less, atMost, greater, atLeast, compared, equal) = Order("en-US", A, B);

            Assert.Multiple(() => {
                Assert.That(equal,    Is.False,            "==");
                Assert.That(compared, Is.Not.Zero,         "CompareTo");
                Assert.That(less,     Is.EqualTo(compared < 0), "<");
                Assert.That(greater,  Is.EqualTo(compared > 0), ">");
                Assert.That(atMost,   Is.EqualTo(compared < 0), "<=");
                Assert.That(atLeast,  Is.EqualTo(compared > 0), ">=");
            });

        }

        [TestCase("")]
        [TestCase("en-US")]
        [TestCase("tr-TR")]
        [Description("RFC 5321 §2.4 - alice@example.com is less than bob@example.com, and an address is neither less nor greater than itself, under every culture (a guard for E-37)")]
        [Property("Finding", "E-37")]
        public void The_operators_order_mailboxes_of_other_names(String Culture)
        {

            var other = Order(Culture, "alice@example.com", "bob@example.com");
            var same  = Order(Culture, "alice@example.com", "alice@example.com");

            Assert.Multiple(() => {
                Assert.That(other, Is.EqualTo((true,  true, false, false, -1, false)));
                Assert.That(same,  Is.EqualTo((false, true, false, true,   0, true)));
            });

        }

        #endregion

    }

}
