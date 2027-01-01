using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// multipart/signed and multipart/encrypted are not OpenPGP's: RFC 1847 defines them for every security
    /// protocol, and the protocol parameter says which one it is. S/MIME signs in multipart/signed as well.
    /// </summary>
    public sealed partial class PgpMimeTests
    {

        #region G-23: a security multipart of another protocol

        private static EMail WithProtocol(String Subtype, String Parameters, String First, String Second)

            => EMail.Parse([
                   "From: alice@example.com",
                   "To: bob@example.org",
                   "Subject: another protocol",
                   "MIME-Version: 1.0",
                   $"Content-Type: multipart/{Subtype}; boundary=b1{Parameters}",
                   "",
                   "--b1",
                   $"Content-Type: {First}",
                   "",
                   "Hello",
                   "--b1",
                   $"Content-Type: {Second}",
                   "Content-Transfer-Encoding: base64",
                   "",
                   "MIIBggYJKoZIhvcNAQcCoIIBczCCAW8CAQExADALBgkqhkiG9w0BBwE=",
                   "--b1--"
               ]);


        [TestCase("application/pkcs7-signature",    TestName = "A multipart/signed of another protocol is not signed with OpenPGP: S/MIME")]
        [TestCase("application/x-pkcs7-signature",  TestName = "A multipart/signed of another protocol is not signed with OpenPGP: S/MIME by its old name")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "G-23")]
        [Description("RFC 3156 §5: \"OpenPGP signed messages are denoted by the \"multipart/signed\" content type, described in [2], with a \"protocol\" parameter which MUST have a value of \"application/pgp-signature\"\" - a message signed with S/MIME (RFC 8551 §3.5.3.2) has no OpenPGP signature, where an invalid one reads as a message somebody changed")]
        public void A_multipart_signed_of_another_protocol_is_not_signed_with_OpenPGP(String Protocol)
        {

            var mail = WithProtocol("signed", $"; protocol=\"{Protocol}\"; micalg=sha-256", "text/plain", $"{Protocol}; name=smime.p7s");

            Assert.Multiple(() => {
                Assert.That(mail.IsPgpSigned,                           Is.False);
                Assert.That(mail.VerifyPgpSignature(alicePub).Status,   Is.EqualTo(PgpVerificationStatus.NoSignature));
            });

        }


        [Test(Description = "RFC 3156 §4: \"OpenPGP encrypted data is denoted by the \"multipart/encrypted\" content type, described in [2], and MUST have a \"protocol\" parameter value of \"application/pgp-encrypted\"\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "G-23")]
        public void A_multipart_encrypted_of_another_protocol_is_not_encrypted_with_OpenPGP()
        {

            var mail = WithProtocol("encrypted", "; protocol=\"application/x-other\"", "application/x-other", "application/octet-stream");

            Assert.That(mail.IsPgpEncrypted, Is.False);

        }


        [TestCase("application/pgp-signature",  TestName = "A multipart/signed of OpenPGP is one (a guard for G-23)")]
        [TestCase("Application/PGP-Signature",  TestName = "A multipart/signed of OpenPGP is one, however it is written (a guard for G-23)")]
        [Property("Finding", "G-23")]
        [Description("RFC 3156 §5, and RFC 2045 §5.1: \"The type, subtype, and parameter names are not case sensitive\" - what is in the signature part here is no signature, and the message is not valid")]
        public void A_multipart_signed_of_OpenPGP_is_one(String Protocol)
        {

            var mail = WithProtocol("signed", $"; protocol=\"{Protocol}\"; micalg=pgp-sha256", "text/plain", Protocol);

            Assert.Multiple(() => {
                Assert.That(mail.IsPgpSigned,                           Is.True);
                Assert.That(mail.VerifyPgpSignature(alicePub).Status,   Is.Not.EqualTo(PgpVerificationStatus.Valid));
            });

        }

        #endregion

    }

}
