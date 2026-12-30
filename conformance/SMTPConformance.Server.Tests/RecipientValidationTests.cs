using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §3.3, §4.5.1, §6.1 and RFC 3463: what the server answers at RCPT once it knows
    /// its mailboxes - one that does not exist, one that is full, a question that cannot be
    /// answered now, the postmaster - and at the end of data when its storage fails.
    /// </summary>
    [TestFixture]
    public sealed class RecipientValidationTests : HermodServerTestBase
    {

        /// <summary>
        /// The mailboxes of hermod.test: alice exists, "full" has no room left, "busy" cannot be
        /// asked about now, "broken" makes the directory throw; nobody else exists.
        /// </summary>
        private sealed class Mailboxes : IRecipientValidator
        {
            public async Task<RecipientCheck> CheckAsync(String recipient, CancellationToken ct = default)
            {

                await Task.Yield();

                return recipient.Split('@')[0].ToLowerInvariant() switch {
                           "alice"   => RecipientCheck.Accept,
                           "full"    => RecipientCheck.Full,
                           "busy"    => RecipientCheck.TryLater,
                           "broken"  => throw new IOException("The test's mailbox directory is unreachable."),
                           _         => RecipientCheck.Unknown
                       };

            }
        }

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RecipientValidator = new Mailboxes() };


        [Test(Description = "RFC 5321 §3.3: a recipient \"known not to be a deliverable address\" gets 550; RFC 3463 X.1.1 \"Bad destination mailbox address\"")]
        public async Task An_unknown_mailbox_is_refused_at_RCPT()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "nobody@hermod.test");

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,          Is.EqualTo(550),      Explain(client));
                Assert.That(rcpts[0].EnhancedCode,  Is.EqualTo("5.1.1"),  Explain(client));
            });

        }


        [Test(Description = "RFC 3463 X.2.2: a full mailbox \"should be used as a persistent transient failure\" - 4.2.2 at RCPT, and the transaction goes on for the other recipients")]
        public async Task A_full_mailbox_is_a_transient_failure_and_the_transaction_goes_on()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "full@hermod.test", "alice@hermod.test");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "x"));
            var stored     = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Class,         Is.EqualTo(4),                             Explain(client));
                Assert.That(rcpts[0].EnhancedCode,  Is.EqualTo("4.2.2"),                       Explain(client));
                Assert.That(rcpts[1].Code,          Is.EqualTo(250),                           Explain(client));
                Assert.That(final?.Code,            Is.EqualTo(250),                           Explain(client));
                Assert.That(stored?.EnvelopeTo,     Is.EqualTo(new[] { "alice@hermod.test" }), "only the recipient that was taken");
            });

        }


        [TestCase("busy@hermod.test",   TestName = "A mailbox the directory cannot answer for now")]
        [TestCase("broken@hermod.test", TestName = "A mailbox directory that fails")]
        [Test(Description = "RFC 5321 §4.2.1: a recipient that cannot be decided now is a transient failure (4yz) - not a refusal, and not a 250 for a message with nowhere to go")]
        public async Task A_recipient_that_cannot_be_decided_now_is_a_transient_failure(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);

            Assert.That(rcpts[0].Class, Is.EqualTo(4), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.5.1: postmaster at a served domain, and <Postmaster> without one, MUST be accepted - also by a server whose directory knows no such mailbox")]
        public async Task The_postmaster_is_accepted_whatever_the_directory_says()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "postmaster@hermod.test", "Postmaster");

            Assert.That(rcpts.Select(rcpt => rcpt.Code), Is.EqualTo(new[] { 250, 250 }), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.5.1: \"MUST support the reserved mailbox \"postmaster\" as a case-insensitive local name\" - the one exception to §2.4's case-sensitive local-part")]
        public async Task The_postmaster_is_accepted_in_any_case()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "POSTMASTER@hermod.test", "PostMaster@hermod.test", "POSTMASTER");

            Assert.That(rcpts.Select(rcpt => rcpt.Code), Is.EqualTo(new[] { 250, 250, 250 }), Explain(client));

        }


        #region S-85: the postmaster in a quoted form (RFC 5321 §4.1.2, §4.5.1)

        /// <summary>
        /// The postmaster's local part in the other forms RFC 5321 §4.1.2 has for it: a
        /// Quoted-string, in any case, with quoted-pairs of characters that need no quoting.
        /// </summary>
        internal static IEnumerable<TestCaseData> QuotedPostmasters()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-85");

            yield return Case("\"postmaster\"@hermod.test",                 "a Quoted-string");
            yield return Case("\"PostMaster\"@hermod.test",                 "a Quoted-string, in another case");
            yield return Case("\"post\\master\"@hermod.test",              "a quoted-pair");
            yield return Case("\"\\p\\o\\s\\t\\m\\a\\s\\t\\e\\r\"@hermod.test",  "every character a quoted-pair");

        }

        /// <summary>
        /// Local parts in quotes that are not the postmaster's in any form: a space, a dot, a
        /// character more.
        /// </summary>
        private static IEnumerable<TestCaseData> QuotedOthers()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-85");

            yield return Case("\"post master\"@hermod.test",   "a space inside");
            yield return Case("\"postmaster \"@hermod.test",   "a space after it");
            yield return Case("\"postmaster.\"@hermod.test",   "a dot after it");

        }


        [TestCaseSource(nameof(QuotedPostmasters))]
        [Description("RFC 5321 §4.1.2: \"For any purposes that require generating or comparing Local-parts (e.g., to specific mailbox names), all quoted forms MUST be treated as equivalent\"; §4.5.1: \"MUST support the reserved mailbox \"postmaster\" as a case-insensitive local name\" - a quoted form of it is the postmaster: accepted whatever the directory says, and the message stored")]
        public async Task The_postmaster_in_a_quoted_form_is_accepted_whatever_the_directory_says(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "postmaster@hermod.test", marker, "x"));

            Assert.Multiple(async () => {
                Assert.That(rcpts[0].Code,                                    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,                                      Is.EqualTo(250),  Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,      "stored");
            });

        }


        [TestCaseSource(nameof(QuotedOthers))]
        [Description("RFC 5321 §4.1.2: the quoted forms of one local part are one - not those of another: a local part in quotes that is not \"postmaster\" without them is no postmaster, and the directory says whether it exists")]
        public async Task A_quoted_local_part_that_is_not_the_postmaster_is_asked_about(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,          Is.EqualTo(550),      Explain(client));
                Assert.That(rcpts[0].EnhancedCode,  Is.EqualTo("5.1.1"),  Explain(client));
            });

        }

        #endregion


        [Test(Description = "RFC 5321 §6.1: with 250 at the end of data the server takes responsibility, and \"MUST NOT lose the message\" - a storage that fails is a transient failure, not a 250")]
        public async Task A_storage_that_fails_is_a_transient_failure()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            Server.Storage.FailFor = marker;

            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "x"));

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,  Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Class,   Is.EqualTo(4),    Explain(client));
            });

        }


        /// <summary>
        /// MAIL, then alice and the postmaster, each with an ORCPT of their own - so that each
        /// gets a copy of its own, with its own Original-Recipient field (RFC 8098 §2.3); the
        /// postmaster's ORCPT names <paramref name="Marker"/>-second. Returns the replies to
        /// the two RCPTs and the final reply.
        /// </summary>
        private static async Task<(SmtpReply[] Rcpts, SmtpReply? Final)> TwoCopiesAsync(RawSmtpClient Client, String Marker)
        {

            await Client.CommandAsync("MAIL FROM:<sender@client.example>");

            SmtpReply[] rcpts = [ await Client.CommandAsync($"RCPT TO:<alice@hermod.test> ORCPT=rfc822;{Marker}-first@client.example"),
                                  await Client.CommandAsync($"RCPT TO:<postmaster@hermod.test> ORCPT=rfc822;{Marker}-second@client.example") ];

            var (_, final) = await Client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", Marker, "x"));

            return (rcpts, final);

        }


        [Test(Description = "RFC 8098 §2.3: recipients with ORCPTs of their own get a copy each, with its own Original-Recipient field - the premise of the test after it (a guard for S-80)")]
        [Property("Finding", "S-80")]
        public async Task Recipients_with_ORCPTs_of_their_own_get_a_copy_each()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker          = Marker();
            var (rcpts, final)  = await TwoCopiesAsync(client, marker);
            var first           = await Server.Storage.WaitForMarkerAsync(marker + "-first");
            var second          = await Server.Storage.WaitForMarkerAsync(marker + "-second");

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),     Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final?.Code,                          Is.EqualTo(250),                 Explain(client));
                Assert.That(Server.Storage.CountWithMarker(marker), Is.EqualTo(2),                 "copies stored" + Explain(client));
                Assert.That(first?.EnvelopeTo,                    Is.EqualTo(new[] { "alice@hermod.test" }),       Explain(client));
                Assert.That(second?.EnvelopeTo,                   Is.EqualTo(new[] { "postmaster@hermod.test" }),  Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §4.2.5: after 4yz at the end of data the server \"MUST NOT make a subsequent attempt to deliver that message. The SMTP client retains responsibility for the delivery of that message\" - a store that fails for the second copy leaves the first undelivered too, or the message is taken with 250 and the server answers for the rest")]
        [Property("Finding", "S-80")]
        public async Task A_store_that_fails_for_one_copy_leaves_none_delivered_behind_a_451()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            Server.Storage.FailFor = marker + "-second";

            var (rcpts, final) = await TwoCopiesAsync(client, marker);
            var delivered      = Server.Storage.CountWithMarker(marker);

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),  Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final,                            Is.Not.Null,                     Explain(client));
                Assert.That(final?.Class == 2 ? 0 : delivered, Is.Zero,
                            $"the end of data was answered with {final?.Code}, and {delivered} copy delivered all the same: the client sends the message again, to both" + Explain(client));
            });

        }

    }


    /// <summary>
    /// RFC 5321 §6.1: a server without a queue has nowhere to put a relayed message.
    /// </summary>
    [TestFixture]
    public sealed class RelayWithoutQueueTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true, WithQueue = false };


        [Test(Description = "RFC 5321 §6.1: a relayed recipient the server has no way to deliver to is refused at RCPT - not taken with 250 and then lost")]
        public async Task A_relayed_recipient_with_nowhere_to_go_is_refused()
        {

            await using var client = await Server.ConnectSignedInAsync();
            var (mail, rcpts) = await client.EnvelopeAsync("alice@hermod.test", "bob@elsewhere.example");

            Assert.Multiple(() => {
                Assert.That(mail.Code,      Is.EqualTo(250),  Explain(client));
                Assert.That(rcpts[0].Class, Is.EqualTo(5),    Explain(client));
            });

        }

    }

}
