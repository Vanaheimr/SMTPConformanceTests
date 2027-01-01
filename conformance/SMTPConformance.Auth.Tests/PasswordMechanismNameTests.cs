using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Auth.Tests
{

    /// <summary>
    /// The user name of the mechanisms that send a password, PLAIN and LOGIN, as the client's system wrote it:
    /// RFC 4616 §2 has it prepared before it is looked up, as RFC 5802 §5.1 has the one of SCRAM (S-72).
    /// </summary>
    [TestFixture]
    public sealed class PasswordMechanismNameTests : HermodServerTestBase
    {

        private const String Password = "correct horse battery staple";
        private const String Juergen  = "jürgen";
        private const String IX       = "IX";

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true, Users = [ new(Juergen, Password), new(IX, Password) ] };

        private static String B64(String Text)
            => Convert.ToBase64String(Encoding.UTF8.GetBytes(Text));

        private async Task<(Int32 Code, String Explanation)> SignIn(String Mechanism, String Name)
        {

            var (client, _) = await Server.ConnectSubmissionAsync();
            await using var __ = client;

            await client.EhloAsync();
            await client.StartTlsAsync();
            await client.EhloAsync();

            if (Mechanism == "PLAIN")
                return ((await client.CommandAsync("AUTH PLAIN " + B64($"\0{Name}\0{Password}"))).Code, Explain(client));

            await client.CommandAsync("AUTH LOGIN");
            await client.CommandAsync(B64(Name));
            return ((await client.CommandAsync(B64(Password))).Code, Explain(client));

        }


        #region S-103: the user name, prepared with SASLprep

        [TestCase("PLAIN", "ju\u0308rgen",  TestName = "The user name of PLAIN is prepared: u and a COMBINING DIAERESIS are the account jürgen")]
        [TestCase("PLAIN", "I\u00ADX",      TestName = "The user name of PLAIN is prepared: RFC 4013 §3, I SOFT HYPHEN X is the account IX")]
        [TestCase("LOGIN", "ju\u0308rgen",  TestName = "The user name of LOGIN is prepared: u and a COMBINING DIAERESIS are the account jürgen")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-103")]
        [Description("RFC 4616 §2: \"The presented authentication identity and password strings, as well as the database authentication identity and password strings, are to be prepared before being used in the verification process. The [SASLPrep] profile of the [StringPrep] algorithm is the RECOMMENDED preparation algorithm\" - the password is, and so is the name of SCRAM (RFC 5802 §5.1); LOGIN has no RFC, and the same accounts")]
        public async Task The_user_name_is_prepared(String Mechanism, String Name)
        {

            var (code, explanation) = await SignIn(Mechanism, Name);

            Assert.That(code, Is.EqualTo(235), explanation);

        }


        [TestCase("PLAIN", Juergen,      235,  TestName = "The user name of PLAIN, sent prepared, signs in (a guard for S-103)")]
        [TestCase("LOGIN", Juergen,      235,  TestName = "The user name of LOGIN, sent prepared, signs in (a guard for S-103)")]
        [TestCase("PLAIN", "jurgen",     535,  TestName = "Another user name of PLAIN does not (a guard for S-103)")]
        [TestCase("PLAIN", "IX\u0007",   535,  TestName = "A user name that cannot be prepared does not (a guard for S-103)")]
        [Property("Finding", "S-103")]
        [Description("RFC 4616 §2: \"if preparation fails or results in an empty string, verification SHALL fail\"")]
        public async Task A_user_name_signs_in_as_before(String Mechanism, String Name, Int32 Expected)
        {

            var (code, explanation) = await SignIn(Mechanism, Name);

            Assert.That(code, Is.EqualTo(Expected), explanation);

        }

        #endregion

        #region S-110: who one asks to act as, prepared as who one is

        [TestCase("ju\u0308rgen", Juergen,         235, Category = TestCategories.KnownIssue, TestName = "The authorization identity of PLAIN is prepared: decomposed, and the name composed")]
        [TestCase(Juergen,        "ju\u0308rgen",  235, Category = TestCategories.KnownIssue, TestName = "The authorization identity of PLAIN is prepared: composed, and the name decomposed")]
        [TestCase("I\u00ADX",     IX,              235, Category = TestCategories.KnownIssue, TestName = "The authorization identity of PLAIN is prepared: I SOFT HYPHEN X is the account IX")]
        [TestCase(Juergen,        Juergen,         235, TestName = "The authorization identity of PLAIN, the name as it is, signs in")]
        [TestCase(IX,             Juergen,         535, TestName = "The authorization identity of PLAIN is another account: refused")]
        [TestCase("\u00AD",       Juergen,         535, TestName = "The authorization identity of PLAIN is empty when it is prepared: refused")]
        [TestCase("IX\u0007",     IX,              535, TestName = "The authorization identity of PLAIN cannot be prepared: refused")]
        [Property("Finding", "S-110")]
        [Description("RFC 4954 §4: \"The authorization identity generated by this [SASL] exchange is a \"simple username\" (in the sense defined in [SASLprep]), and both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep] algorithm to prepare these names for transmission or comparison\" - a SHOULD; \"If preparation of the authorization identity fails or results in an empty string (unless it was transmitted as the empty string), the server MUST fail the authentication\"")]
        public async Task The_authorization_identity_is_prepared(String ActAs, String Name, Int32 Expected)
        {

            var (client, _) = await Server.ConnectSubmissionAsync();
            await using var __ = client;

            await client.EhloAsync();
            await client.StartTlsAsync();
            await client.EhloAsync();

            var reply = await client.CommandAsync("AUTH PLAIN " + B64($"{ActAs}\0{Name}\0{Password}"));

            Assert.That(reply.Code, Is.EqualTo(Expected), Explain(client));

        }

        #endregion

    }

}
