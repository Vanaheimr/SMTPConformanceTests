using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §2.4: "Verbs and argument values (e.g., "TO:" or "to:" in the RCPT command and
    /// extension name keywords) are not case sensitive, with the sole exception in this
    /// specification of a mailbox local-part"; "The local-part of a mailbox MUST BE treated as case
    /// sensitive. Therefore, SMTP implementations MUST take care to preserve the case of mailbox
    /// local-parts." Relaying is open here (no AUTH needed), so that a relayed recipient is a queued
    /// one - and the server that relays it is not the one that decides what its local-part means.
    /// </summary>
    [TestFixture]
    public sealed class CaseTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RequireAuthForRelay = false };


        /// <summary>
        /// MAIL, the RCPTs and a message with a marker, as the commands are given; the replies, and
        /// the copies of the message the server queued for relaying.
        /// </summary>
        private async Task<(SmtpReply Mail, SmtpReply[] Rcpts, SmtpReply? Final, QueuedRelay[] Relayed, String Marker, RawSmtpClient Client)> Send(String MailFrom, params String[] RcptTo)
        {

            var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            var mail   = await client.CommandAsync(MailFrom);
            var rcpts  = new List<SmtpReply>();

            foreach (var rcpt in RcptTo)
                rcpts.Add(await client.CommandAsync(rcpt));

            SmtpReply? final = null;

            if (mail.Code == 250 && rcpts.Any(rcpt => rcpt.Code == 250))
                (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var relayed = Server.Queue.Queued.Where(queued => queued.MessageContent.Contains(marker))
                                             .Select(queued => new QueuedRelay(queued.EnvelopeFrom, [.. queued.EnvelopeTo]))
                                             .ToArray();

            return (mail, [.. rcpts], final, relayed, marker, client);

        }

        private sealed record QueuedRelay(String EnvelopeFrom, String[] EnvelopeTo);


        #region Keywords and values of the parameters

        public static IEnumerable<TestCaseData> ParametersInAnyCase()
        {

            TestCaseData Case(String MailFrom, String RcptTo)
                => new TestCaseData(MailFrom, RcptTo).SetName($"{MailFrom} / {RcptTo} is taken");

            yield return Case("mail from:<sender@client.example>",                           "rcpt to:<alice@hermod.test>");
            yield return Case("Mail From:<sender@client.example>",                           "Rcpt To:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> size=100",                 "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> Body=8bitMime",            "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> body=7bit",                "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> smtputf8",                 "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> ret=hdrs envid=QQ314159",  "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example> Ret=Full",                 "RCPT TO:<alice@hermod.test>");
            yield return Case("MAIL FROM:<sender@client.example>",                           "RCPT TO:<alice@hermod.test> notify=success,failure");
            yield return Case("MAIL FROM:<sender@client.example>",                           "RCPT TO:<alice@hermod.test> Notify=Delay");
            yield return Case("MAIL FROM:<sender@client.example>",                           "RCPT TO:<alice@hermod.test> orcpt=rfc822;alice@hermod.test");
            yield return Case("MAIL FROM:<sender@client.example>",                           "RCPT TO:<alice@hermod.test> ORCPT=RFC822;alice@hermod.test");

        }

        [TestCaseSource(nameof(ParametersInAnyCase))]
        [Description("RFC 5321 §2.4: \"Verbs and argument values (e.g., \"TO:\" or \"to:\" in the RCPT command and extension name keywords) are not case sensitive\"; RFC 1870 §3, RFC 6152 §2, RFC 6531 §3.4, RFC 3461 §4: the keywords and the values of SIZE, BODY, SMTPUTF8, RET, ENVID, NOTIFY and ORCPT, as their RFCs give them in upper case")]
        public async Task Keywords_and_values_are_taken_in_any_case(String MailFrom, String RcptTo)
        {

            var (mail, rcpts, final, _, _, client) = await Send(MailFrom, RcptTo);
            await using var _ = client;

            Assert.Multiple(() => {
                Assert.That(mail.Code,             Is.EqualTo(250), Explain(client));
                Assert.That(rcpts.Single().Code,   Is.EqualTo(250), Explain(client));
                Assert.That(final?.Code,           Is.EqualTo(250), Explain(client));
            });

        }

        #endregion


        #region The case of a local-part

        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\" - a relayed recipient is queued as the client gave it")]
        public async Task A_relayed_recipient_keeps_the_case_of_its_local_part()
        {

            var (_, rcpts, final, relayed, _, client) = await Send("MAIL FROM:<sender@client.example>", "RCPT TO:<Bob.Smith@elsewhere.example>");
            await using var _ = client;

            Assert.Multiple(() => {
                Assert.That(rcpts.Single().Code,                     Is.EqualTo(250),                                 Explain(client));
                Assert.That(final?.Code,                             Is.EqualTo(250),                                 Explain(client));
                Assert.That(relayed.SelectMany(mail => mail.EnvelopeTo), Is.EqualTo(new[] { "Bob.Smith@elsewhere.example" }), Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\" - the reverse-path of a relayed message is queued as the client gave it: it is where a bounce goes")]
        public async Task A_relayed_reverse_path_keeps_the_case_of_its_local_part()
        {

            var (mail, _, final, relayed, _, client) = await Send("MAIL FROM:<John.Doe@client.example>", "RCPT TO:<bob@elsewhere.example>");
            await using var _ = client;

            Assert.Multiple(() => {
                Assert.That(mail.Code,                                 Is.EqualTo(250),                               Explain(client));
                Assert.That(final?.Code,                               Is.EqualTo(250),                               Explain(client));
                Assert.That(relayed.Select(mail => mail.EnvelopeFrom), Is.EqualTo(new[] { "John.Doe@client.example" }), Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"for some hosts, the user \"smith\" is different from the user \"Smith\"\" - two relayed recipients whose local-parts differ in case alone are two recipients, both queued; the host of their domain decides whether they are one mailbox")]
        public async Task Relayed_recipients_that_differ_in_case_alone_are_two_recipients()
        {

            var (_, rcpts, final, relayed, _, client) = await Send("MAIL FROM:<sender@client.example>", "RCPT TO:<Smith@elsewhere.example>", "RCPT TO:<smith@elsewhere.example>");
            await using var _ = client;

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),             Is.All.EqualTo(250),                                                              Explain(client));
                Assert.That(final?.Code,                                  Is.EqualTo(250),                                                                  Explain(client));
                Assert.That(relayed.SelectMany(mail => mail.EnvelopeTo), Is.EquivalentTo(new[] { "Smith@elsewhere.example", "smith@elsewhere.example" }), Explain(client));
            });

        }

        #endregion

    }

}
