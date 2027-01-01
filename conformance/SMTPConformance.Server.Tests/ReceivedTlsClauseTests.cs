using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 8314 §4.3 - the "tls" clause of a Received field: tls-cipher-clause = CFWS "tls" FWS tls-cipher
    /// [ CFWS tls-dh-group-clause ], one of the Additional-Registered-Clauses of RFC 5321 §4.4, behind "for".
    /// </summary>
    [TestFixture]
    public sealed class ReceivedTlsClauseTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };

        private async Task<String> ReceivedOf(RawSmtpClient Client)
        {

            var marker = Marker();

            await Client.EnvelopeAsync("alice@hermod.test", "alice@hermod.test");
            var (_, final) = await Client.DataAsync($"From: <alice@hermod.test>\r\nTo: <alice@hermod.test>\r\nDate: Fri, 1 Jan 2027 10:00:00 +0000\r\nSubject: {marker}\r\n\r\nHello.\r\n");
            Assert.That(final?.Code, Is.EqualTo(250), Explain(Client));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            return Regex.Replace(Regex.Match(stored?.Raw ?? "", @"^Received:[^\r\n]*(\r\n[ \t][^\r\n]*)*", RegexOptions.Multiline).Value, @"\s+", " ");

        }


        #region S-101: the cipher suite of a submission

        [Test(Description = "RFC 8314 §4.3: \"This clause SHOULD be included whenever a Submission server generates a Received header field for a message received via TLS. The value included in this additional clause SHOULD be the registered ciphersuite name (e.g., TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-101")]
        public async Task The_Received_field_of_a_submission_over_TLS_names_the_cipher_suite()
        {

            await using var client = await Server.ConnectSignedInAsync();

            var received = await ReceivedOf(client);

            Assert.That(received, Does.Match(@" tls TLS_[A-Z0-9_]+( group [A-Za-z0-9_-]+)?\s*;"), received);

        }


        [Test(Description = "RFC 8314 §4.3: a message that did not come over TLS has no cipher suite to name - a guard for S-101")]
        [Property("Finding", "S-101")]
        public async Task The_Received_field_of_a_message_in_cleartext_names_none()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var received = await ReceivedOf(client);

            Assert.Multiple(() => {
                Assert.That(received, Does.Contain(" with ESMTP "),       received);
                Assert.That(received, Does.Not.Match(@"(?i)[ )]tls "),    received);
            });

        }

        #endregion

    }

}
