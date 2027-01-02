using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The lines of an ARC set that Hermod's ARC sealer adds to a message.
    /// </summary>
    [TestFixture]
    public sealed class ArcSealerLineTests
    {

        private static readonly TestDkimKey Key = new ("forwarder.example", "arc");

        [OneTimeTearDown]
        public void DisposeTheKey()
            => Key.Dispose();


        /// <summary>
        /// A message with so many DKIM signatures, sealed with so many results of them.
        /// </summary>
        private static String Sealed(Int32 Signatures, Int32 Results)

            => new ArcSealer(new ArcConfig { Domain = Key.Domain, Selector = Key.Selector, PrivateKeyPem = Key.ExportPrivateKeyPem() }, new CapturingLogger()).
                   Seal(String.Concat(Enumerable.Range(1, Signatures).Select(number => $"DKIM-Signature: v=1; a=rsa-sha256; d=list{number}.example; s=s1;\r\n\th=from; bh=AAAA; b=BBBB\r\n")) +
                        "From: <news@origin.example>\r\n" +
                        "Subject: sealed\r\n" +
                        "Date: Thu, 19 Nov 2026 10:00:00 +0000\r\n" +
                        "\r\n" +
                        "Hello.\r\n",
                        "forwarder.example",
                        "spf=pass smtp.mailfrom=origin.example" + String.Concat(Enumerable.Range(1, Results).Select(number => $"; dkim=pass header.d=list{number}.example header.s=s1 header.b=BBBB")),
                        ArcResult.None);


        private const String Lines = "RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters, and SHOULD be no more than 78 characters, excluding the CRLF\"; RFC 5321 §4.5.3.1.6: a text line has 1000 octets at most, CR LF included";

        [TestCase(70,  1, TestName = "An ARC set over a message of many DKIM signatures has lines of 998 characters at most",    Description = Lines + " - h= of the AMS names DKIM-Signature once for each (RFC 8617 §4.1.2, a SHOULD)", Category = TestCategories.KnownIssue)]
        [TestCase( 1, 20, TestName = "An ARC set with many authentication results has lines of 998 characters at most",           Description = Lines + " - the results go into the ARC-Authentication-Results", Category = TestCategories.KnownIssue)]
        [TestCase( 2,  2, TestName = "An ARC set over a message of two DKIM signatures has lines of 998 characters at most",     Description = Lines + " (a guard)")]
        [Property("Finding", "A-25")]
        public void The_lines_of_an_ARC_set_have_998_characters_at_most(Int32 Signatures, Int32 Results)
        {

            var message  = Sealed(Signatures, Results);
            var longest  = message.Split("\r\n").MaxBy(line => line.Length)!;

            Assert.Multiple(() => {
                Assert.That(message,         Does.StartWith("ARC-"));
                Assert.That(longest.Length,  Is.LessThanOrEqualTo(998), longest[..60] + " ...");
            });

        }


        [TestCase(70, 20)]
        [TestCase( 2,  2)]
        [Description("RFC 8617 §5.2: what the sealer adds validates, folded or not (a guard)")]
        [Property("Finding", "A-25")]
        public void An_ARC_set_of_many_signatures_and_results_validates(Int32 Signatures, Int32 Results)
        {

            using var rsa = Key.PublicKey();

            Assert.That(TestArc.Validate(Sealed(Signatures, Results), rsa), Is.EqualTo(("pass", "1 ARC set(s)")));

        }

    }

}
