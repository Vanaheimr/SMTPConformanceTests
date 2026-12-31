using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What a relay whose own domain is configured in U-labels ("relais.bücher.test") writes into
    /// the messages it makes or signs. A header field in UTF-8 makes a message an internationalized
    /// one (RFC 6532), and RFC 6531 §3.2 has such a message go to no server that does not offer
    /// SMTPUTF8 - "the internationalized domain name in A-label form ... is not considered to be
    /// "internationalized"".
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        private const String OwnNameInULabels = "relais.bücher.test";
        private const String OwnNameInALabels = "relais.xn--bcher-kva.test";


        #region D-27: a bounce of a relay named in U-labels

        [TestCase(OwnNameInULabels, Category = TestCategories.KnownIssue)]
        [TestCase(OwnNameInALabels)]
        [Description("RFC 5321 §6.1: \"If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message\" - for a sender and a message in ASCII, whose server does not offer SMTPUTF8, one that arrives there, whichever way the relay's name is written in its configuration")]
        [Property("Finding", "D-27")]
        public async Task A_bounce_arrives_at_a_server_without_SMTPUTF8(String Hostname)
        {

            var report = await ReportTo(NextHopWithoutSmtpUtf8, "MAIL FROM:<app@client.example>", Hostname: Hostname);

            Assert.Multiple(() => {
                Assert.That(report.Queued.Status, Is.EqualTo(QueueItemStatus.Delivered),                  report.Explanation);
                Assert.That(report.Text,          Does.Contain("Final-Recipient: rfc822; gone@outbound.test"), report.Explanation);
            });

        }


        [TestCase("From",          OwnNameInULabels, Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID",    OwnNameInULabels, Category = TestCategories.KnownIssue)]
        [TestCase("Reporting-MTA", OwnNameInULabels, Category = TestCategories.KnownIssue)]
        [TestCase("From",          OwnNameInALabels)]
        [TestCase("Message-ID",    OwnNameInALabels)]
        [TestCase("Reporting-MTA", OwnNameInALabels)]
        [Description("RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\" - in a bounce for a sender who used no SMTPUTF8, the relay is named by its A-labels: in From and Message-ID, and in the Reporting-MTA of the status part (RFC 3464 §2.1: \"\"7bit\" encoding is sufficient and MUST be used\")")]
        [Property("Finding", "D-27")]
        public async Task A_bounce_names_the_relay_in_A_labels(String Field, String Hostname)
        {

            await using var nextHop = NextHopRefusing(NoSuchUser);

            var run    = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example>", [ GoneRecipient ], Hostname: Hostname);
            var bounce = run.Reports.Single().MessageContent;
            var value  = Regex.Match(bounce, $@"^{Field}:[ \t]*(?<value>[^\r\n]*)", RegexOptions.Multiline).Groups["value"].Value;

            Assert.That(value, Does.Match(@"(@|dns; ?)" + Regex.Escape(OwnNameInALabels) + ">?$"), run.Explain(nextHop));

        }

        #endregion


        #region O-51: a DKIM signature for a domain configured in U-labels

        private const String SigningDomainInULabels = "bücher.test";
        private const String SigningDomainInALabels = "xn--bcher-kva.test";

        /// <summary>
        /// The key's record under the A-labels of its name, as the DNS has it.
        /// </summary>
        private static Dictionary<String, String> InTheDns(DkimKey Key, String Selector)
            => new() { [$"{Selector}._domainkey.{SigningDomainInALabels}"] = Key.Record };


        [TestCase(SigningDomainInULabels, "rsa",       "rsa",               Category = TestCategories.KnownIssue)]
        [TestCase(SigningDomainInALabels, "schlüssel", "xn--schlssel-95a",  Category = TestCategories.KnownIssue)]
        [TestCase(SigningDomainInALabels, "rsa",       "rsa")]
        [Description("RFC 6376 §3.5, of d=: \"Internationalized domain names MUST be encoded as A-labels\", and of s=: \"Internationalized selector names MUST be encoded as A-labels\"; RFC 8616 §5: \"This rule is relaxed only for internationalized message header fields\" - the signature of a message in ASCII names its domain and its selector so, and holds")]
        [Property("Finding", "O-51")]
        public async Task A_signature_names_its_domain_and_its_selector_in_A_labels(String Domain, String Selector, String SelectorInALabels)
        {

            var key       = RsaKey(Domain, Selector);
            var message   = await SendSigned(Letter($"news@{SigningDomainInALabels}", "Hello."), new DkimSigner(key.Config, new CapturingLogger()));
            var signature = TestDkimVerifier.Verify(message, InTheDns(key, SelectorInALabels)).Single();

            Assert.Multiple(() => {
                Assert.That(signature.Domain,   Is.EqualTo(SigningDomainInALabels), message);
                Assert.That(signature.Selector, Is.EqualTo(SelectorInALabels),      message);
                Assert.That(signature.Valid,    Is.True,                            signature.Detail + "\n" + message);
            });

        }


        [TestCase(SigningDomainInULabels, Category = TestCategories.KnownIssue)]
        [TestCase(SigningDomainInALabels)]
        [Description("RFC 6531 §3.2: a client \"MUST NOT transmit a mail message containing internationalized mail headers\" to a server that does not offer SMTPUTF8 - the relay's own signature does not make one of a message in ASCII, which goes to that server signed")]
        [Property("Finding", "O-51")]
        public async Task A_signed_message_reaches_a_server_without_SMTPUTF8(String Domain)
        {

            var key     = RsaKey(Domain);
            var message = await SendSigned(Letter($"news@{SigningDomainInALabels}", "Hello."),
                                           new DkimSigner(key.Config, new CapturingLogger()),
                                           Extensions: NextHopWithoutSmtpUtf8);

            Assert.That(TestDkimVerifier.Verify(message, InTheDns(key, "rsa")).Select(signature => signature.Valid), Is.EqualTo(new[] { true }), message);

        }


        [Test(Description = "RFC 8616 §5: in an internationalized message \"IDNs SHOULD be represented as U-labels\" in d=, and \"A-labels remain valid\" - the signature of such a message holds, whichever it has (a guard)")]
        [Property("Finding", "O-51")]
        public async Task The_signature_of_an_internationalized_message_holds()
        {

            var key     = RsaKey(SigningDomainInULabels);
            var message = await SendSigned(Letter($"news@{SigningDomainInULabels}", "Hello."), new DkimSigner(key.Config, new CapturingLogger()));

            // The verifier reads octets as Latin-1: U-labels are their UTF-8 octets to it.
            var records = InTheDns(key, "rsa");
            records[$"rsa._domainkey.{System.Text.Encoding.Latin1.GetString(System.Text.Encoding.UTF8.GetBytes(SigningDomainInULabels))}"] = key.Record;

            Assert.That(TestDkimVerifier.Verify(message, records).Select(signature => signature.Valid), Is.EqualTo(new[] { true }), message);

        }

        #endregion

    }

}
