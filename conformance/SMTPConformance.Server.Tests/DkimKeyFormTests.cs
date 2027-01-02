using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The two forms an RSA key has in the p= tag of a DKIM key record: the RSAPublicKey that
    /// RFC 6376 §3.6.1 names, and the SubjectPublicKeyInfo that is published.
    /// </summary>
    [TestFixture]
    public sealed class DkimKeyFormTests
    {

        private const String Author = "author.test";

        private static String Message()

            => $"From: <news@{Author}>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               "Subject: the form of a key\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@{Author}>\r\n" +
               "Date: Fri, 20 Nov 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello.\r\n";

        private static async Task<(DkimResult Result, String? Details)> Verify(TXT KeyRecord, String SignedMessage)
        {

            var dns = new StubDnsClient().Answer(KeyRecord.DomainName.FullName, DNSResourceRecordTypes.TXT, KeyRecord);

            var (result, details, _) = await new DNSVerifier(dns, new CapturingLogger()).VerifyDkimAsync(Encoding.UTF8.GetBytes(SignedMessage));

            return (result, details);

        }


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-62")]
        [Description("RFC 6376 §3.6.1, k=: \"The \"rsa\" key type indicates that an ASN.1 DER-encoded [ITU-X660-1997] RSAPublicKey (see [RFC3447], Sections 3.1 and A.1.1) is being used in the \"p=\" tag\", and \"Signers and Verifiers MUST support the \"rsa\" key type\" - a key published as the RFC has it verifies")]
        public async Task A_key_published_as_an_RSAPublicKey_verifies()
        {

            using var key = new TestDkimKey(Author);

            var (result, details) = await Verify(key.RecordOfAnRsaPublicKey(), key.Sign(Message()));

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [Test(Description = "RFC 6376 §3.6.1: the SubjectPublicKeyInfo of a key, which is what is published, verifies as well (a guard)")]
        [Property("Finding", "V-62")]
        public async Task A_key_published_as_a_SubjectPublicKeyInfo_verifies()
        {

            using var key = new TestDkimKey(Author);

            var (result, details) = await Verify(key.Record(), key.Sign(Message()));

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [TestCase(false, TestName = "The RSAPublicKey of another key does not verify")]
        [TestCase(true,  TestName = "The RSAPublicKey of a key of 512 bits does not verify")]
        [Description("RFC 6376 §6.1.3: a signature that does not hold under the published key is none; RFC 8301 §3.2: \"Verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid signatures\" - whatever the form of the key (a guard)")]
        [Property("Finding", "V-62")]
        public async Task An_RSAPublicKey_is_checked_as_any_key(Boolean Short)
        {

            using var key       = new TestDkimKey(Author, Bits: Short ? 512 : 2048);
            using var other     = new TestDkimKey(Author);

            var (result, details) = await Verify((Short ? key : other).RecordOfAnRsaPublicKey(), key.Sign(Message()));

            Assert.That(result, Is.Not.EqualTo(DkimResult.Pass), details);

        }

    }

}
