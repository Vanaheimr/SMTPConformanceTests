using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests;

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
    [Category(TestCategories.KnownIssue)]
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
    [Category(TestCategories.KnownIssue)]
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
    [Category(TestCategories.KnownIssue)]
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

}
