using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// S-94: mail to the postmaster from a domain whose SPF or DMARC record does not cover the
    /// client. RFC 5321 §4.5.1: "SMTP systems are expected to make every reasonable effort to accept
    /// mail directed to Postmaster from any other system on the Internet. In extreme cases -- such as
    /// to contain a denial of service attack or other breach of security -- an SMTP server may block
    /// mail directed to Postmaster. However, such arrangements SHOULD be narrowly tailored so as to
    /// avoid blocking messages that are not part of such attacks." What becomes of a message that
    /// fails SPF or DMARC is the receiver's own choice (RFC 7208 §8.4, "a matter of local policy";
    /// RFC 7489 §6.7, "Final disposition of a message is always a matter of local policy"), so
    /// neither asks for the postmaster's mail to be refused. The server lets a client a DNS blocklist
    /// names through to the postmaster already (BlocklistTests).
    /// </summary>
    [TestFixture]
    public sealed class PostmasterAuthenticationTests : HermodServerTestBase
    {

        #region Setup

        /// <summary>
        /// Its SPF record names another host than the client of these tests, and says "-all".
        /// </summary>
        private const String SpfDomain    = "spf-fail.test";

        /// <summary>
        /// Its DMARC record says p=reject; nothing in the messages here authenticates it.
        /// </summary>
        private const String DmarcDomain  = "dmarc-reject.test";

        [SetUp]
        public void PublishTheRecords()
        {
            Publish(SpfDomain,               "v=spf1 ip4:192.0.2.25 -all");
            Publish("_dmarc." + DmarcDomain, "v=DMARC1; p=reject");
        }

        private void Publish(String Name, String Text)
            => Server.Dns.Answer(Name, DNSResourceRecordTypes.TXT,
                                 new TXT(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), Text));

        /// <summary>
        /// One transaction: the replies to RCPT and to the end of data, and the message as stored.
        /// </summary>
        private async Task<(Int32 Rcpt, Int32? Final, StoredMessage? Stored, String Explanation)> SendAsync(String Helo, String MailFrom, String Author, String RcptTo)
        {

            await using var client = await Server.ConnectAndEhloAsync(Helo);

            var marker       = Marker();
            var (_, rcpts)   = await client.EnvelopeAsync(MailFrom, RcptTo);
            var (_, final)   = await client.DataAsync(RawSmtpClientExtensions.Message(Author, "postmaster@hermod.test", marker, "Our mail to you is refused. Why?"));
            var stored       = final?.Code == 250 ? await Server.Storage.WaitForMarkerAsync(marker) : null;

            return (rcpts[0].Code, final?.Code, stored, Explain(client));

        }

        #endregion


        private static IEnumerable<TestCaseData> RefusedByPolicy()
        {

            TestCaseData Case(String Name, String Helo, String MailFrom, String Author, String RcptTo, String Result)
                => new TestCaseData(Helo, MailFrom, Author, RcptTo, Result).SetName($"The postmaster gets mail that fails {Name}")
                                                                           .SetProperty("Finding", "S-94");

            yield return Case("SPF",                                    "client.example",   $"admin@{SpfDomain}",  $"admin@{SpfDomain}",    "postmaster@hermod.test",      "spf=fail");
            yield return Case("SPF: without a domain",                  "client.example",   $"admin@{SpfDomain}",  $"admin@{SpfDomain}",    "Postmaster",                  "spf=fail");
            yield return Case("SPF: at the server's own name",          "client.example",   $"admin@{SpfDomain}",  $"admin@{SpfDomain}",    "postmaster@mx.hermod.test",   "spf=fail");
            yield return Case("SPF: in quotes",                         "client.example",   $"admin@{SpfDomain}",  $"admin@{SpfDomain}",    "\"postmaster\"@hermod.test",  "spf=fail");
            yield return Case("SPF: a null reverse-path, its HELO name", SpfDomain,          "",                    $"admin@{SpfDomain}",    "postmaster@hermod.test",      "spf=fail");
            yield return Case("DMARC with p=reject",                    "client.example",   "bounce@client.example", $"admin@{DmarcDomain}", "postmaster@hermod.test",      "dmarc=fail");

        }

        [TestCaseSource(nameof(RefusedByPolicy))]
        [Description("RFC 5321 §4.5.1: \"SMTP systems are expected to make every reasonable effort to accept mail directed to Postmaster from any other system on the Internet\" - a domain whose SPF or DMARC record is wrong is one that has to ask the postmaster why its mail is refused; the message is taken, with the result written into it (RFC 7208 §8.4)")]
        public async Task The_postmaster_gets_mail_that_fails_SPF_or_DMARC(String Helo, String MailFrom, String Author, String RcptTo, String Result)
        {

            var (rcpt, final, stored, explanation) = await SendAsync(Helo, MailFrom, Author, RcptTo);

            Assert.That(rcpt,         Is.EqualTo(250),      explanation);
            Assert.That(final,        Is.EqualTo(250),      explanation);
            Assert.That(stored,       Is.Not.Null,          "stored");
            Assert.That(stored!.Raw,  Does.Contain(Result), "the result, for the postmaster to see");

        }


        [TestCase("client.example", "admin@" + SpfDomain,     "admin@" + SpfDomain,   TestName = "Another mailbox does not get mail that fails SPF")]
        [TestCase("client.example", "bounce@client.example",  "admin@" + DmarcDomain, TestName = "Another mailbox gets mail that fails DMARC with p=reject marked, or not at all")]
        [Description("RFC 7208 §8.4: \"If the checking software chooses to reject the mail during the SMTP transaction, then it SHOULD use an SMTP reply code of 550\" - for every mailbox but the postmaster the same messages stay refused; one that p=reject alone speaks against may be taken, and is marked then (RFC 9989 §7.4, V-50) (a guard for S-94)")]
        [Property("Finding", "S-94")]
        public async Task Another_mailbox_does_not_get_mail_that_fails_SPF_or_DMARC(String Helo, String MailFrom, String Author)
        {

            var (rcpt, final, stored, explanation) = await SendAsync(Helo, MailFrom, Author, "alice@hermod.test");

            Assert.That(rcpt, Is.EqualTo(250), explanation);

            if (final == 250 && Author.EndsWith("@" + DmarcDomain))
                Assert.That(stored?.Raw, Does.Contain("X-DMARC-Quarantine: true"), explanation);
            else
                Assert.That(final, Is.EqualTo(550), explanation);

        }

    }

}
