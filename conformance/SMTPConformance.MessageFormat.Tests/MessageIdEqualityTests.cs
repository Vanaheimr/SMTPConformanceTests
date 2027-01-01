using System.Globalization;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// When two message ids are the same one. RFC 5322 §3.6.4 has no rule for comparing them but what an
    /// id is: "a unique message identifier", which "pertains to exactly one version of a particular
    /// message" - and whoever makes them may tell two messages apart by the case of a letter.
    /// </summary>
    [TestFixture]
    public sealed class MessageIdEqualityTests
    {

        [Test(Description = "RFC 5322 §3.6.4: \"A message identifier pertains to exactly one version of a particular message\" - two ids whose left-hand sides differ, in the case of a letter only, are of two messages; no requirement says so of the comparison itself")]
        [Property("Finding", "E-95")]
        [Category(TestCategories.KnownIssue)]
        public void Two_ids_that_differ_in_a_capital_are_two_ids()

            => Assert.That(Message_Id.Parse("CAF0aBcD@mail.example") == Message_Id.Parse("CAF0AbCd@mail.example"),  Is.False);


        [TestCase("CAF0aBcD@mail.example",   "CAF0AbCd@mail.example",  Category = TestCategories.KnownIssue, TestName = "Equal message ids have one hash: the left-hand side in other capitals")]
        [TestCase("1.2@mail.example",        "1.2@MAIL.example",       Category = TestCategories.KnownIssue, TestName = "Equal message ids have one hash: the domain in other capitals")]
        [TestCase("1.2@mail.example",        "1.2@mail.example",                                             TestName = "Equal message ids have one hash: the same id")]
        [TestCase("1.2@mail.example",        "1.3@mail.example",                                             TestName = "Equal message ids have one hash: another id")]
        [Property("Finding", "E-95")]
        [Description("No requirement of an RFC: what Equals calls equal has to have one hash code, or a set of the ids that were seen knows an id or does not, as it happens")]
        public void Equal_ids_have_one_hash(String One, String Other)
        {

            var one    = Message_Id.Parse(One);
            var other  = Message_Id.Parse(Other);

            Assert.That(new HashSet<Message_Id> { one }.Contains(other), Is.EqualTo(one.Equals(other)));

        }


        [Test(Description = "No requirement of an RFC (a guard): an id is itself, and the same one, under every culture")]
        [Property("Finding", "E-95")]
        public void An_id_is_itself_under_the_Turkish_culture()
        {

            var culture = CultureInfo.CurrentCulture;

            try
            {
                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("tr-TR");
                Assert.That(Message_Id.Parse("ID1@MAIL.example"), Is.EqualTo(Message_Id.Parse("ID1@MAIL.example")));
            }
            finally
            {
                CultureInfo.CurrentCulture = culture;
            }

        }

    }

}
