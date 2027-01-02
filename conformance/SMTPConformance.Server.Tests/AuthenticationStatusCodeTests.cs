using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 7372: the enhanced status codes of a message refused for its authentication.
    /// </summary>
    [TestFixture]
    public sealed class AuthenticationStatusCodeTests : HermodServerTestBase
    {

        private void Publish(String Name, String Record)
            => Server.Dns.Answer(Name, DNSResourceRecordTypes.TXT,
                                 new TXT(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), Record));


        private const String Several  = "RFC 7372 §4: \"If a receiving server performs multiple authentication checks and more than one of them fails, thus warranting rejection of the message, the SMTP server SHOULD use the code that indicates multiple methods failed rather than only reporting the first one that failed\" - X.7.26, \"Multiple authentication checks failed\" (§3.4). SPF fails, the author's DKIM signature is broken, and so DMARC fails too";

        private const String One      = "RFC 7372 §3.2: X.7.23 \"is returned when a message completed an SPF check that produced a \"fail\" result, contrary to local policy requirements. Used in place of 5.7.1\" - one check that failed has its own code (a guard)";

        [TestCase(true,  "5.7.26", TestName = "A message refused for its authentication has the code of what failed: SPF, DKIM and DMARC", Description = Several, Category = TestCategories.KnownIssue)]
        [TestCase(false, "5.7.23", TestName = "A message refused for its authentication has the code of what failed: SPF alone",           Description = One)]
        [Property("Finding", "S-113")]
        public async Task A_message_refused_for_its_authentication_has_the_code_of_what_failed(Boolean All, String Expected)
        {

            var domain = All ? "all.codes.author.test" : "spf.codes.author.test";

            Publish(domain, "v=spf1 -all");

            using var key = new TestDkimKey(domain);

            var message = DkimResultTests.Message(domain, Marker());

            if (All)
            {
                Publish("_dmarc." + domain, "v=DMARC1; p=reject");
                Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());
                message = key.Sign(message).Replace("Hello.", "Hallo.");
            }

            await using var client = await Server.ConnectAndEhloAsync("mx." + domain);

            var (mail, rcpts)  = await client.EnvelopeAsync($"news@{domain}", "alice@hermod.test");
            Assert.That(mail.Code,      Is.EqualTo(250), Explain(client));
            Assert.That(rcpts[0].Code,  Is.EqualTo(250), Explain(client));

            var (_, final)     = await client.DataAsync(message);

            Assert.That(final?.Code, Is.EqualTo(550), Explain(client));
            Assert.That(final!.Lines[0].Split(' ')[0], Is.EqualTo(Expected), Explain(client));

        }

    }

}
