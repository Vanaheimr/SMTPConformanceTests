using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive. Therefore,
    /// SMTP implementations MUST take care to preserve the case of mailbox local-parts. In
    /// particular, for some hosts, the user "smith" is different from the user "Smith"." What the
    /// relay hands to the next hop - and to whom it reports what became of it.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region The case of a local-part, relayed

        private static String? PathOf(String? Line)
            => Line is null ? null : Line[(Line.IndexOf('<') + 1)..Line.IndexOf('>')];


        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\" - the relay names reverse-path and recipient to the next hop as its client named them")]
        public async Task The_relay_keeps_the_case_of_the_local_parts()
        {

            var script = new SmtpServerScript();
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, "MAIL FROM:<John.Doe@client.example>", [ "RCPT TO:<Bob.Smith@outbound.test>" ]);

            var transaction = script.Transactions.SingleOrDefault();

            Assert.That(transaction, Is.Not.Null, run.Explain(nextHop));
            Assert.Multiple(() => {
                Assert.That(PathOf(transaction!.MailFromLine),            Is.EqualTo("John.Doe@client.example"),          run.Explain(nextHop));
                Assert.That(transaction.RcptToLines.Select(l => PathOf(l)), Is.EqualTo(new[] { "Bob.Smith@outbound.test" }), run.Explain(nextHop));
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"for some hosts, the user \"smith\" is different from the user \"Smith\"\" - two recipients the relay took, whose local-parts differ in case alone, are two RCPTs to the next hop")]
        public async Task The_relay_hands_on_recipients_that_differ_in_case_alone()
        {

            var script = new SmtpServerScript();
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example>", [ "RCPT TO:<Smith@outbound.test>", "RCPT TO:<smith@outbound.test>" ]);

            Assert.That(script.Transactions.SelectMany(t => t.RcptToLines).Select(l => PathOf(l)),
                        Is.EquivalentTo(new[] { "Smith@outbound.test", "smith@outbound.test" }),
                        run.Explain(nextHop));

        }


        [Test(Description = "RFC 3461 §4.2: \"the ORCPT parameter ... MUST be relayed\" as it was given, and §4.4: ENVID too - an xtext keeps its case, and so does the address in it")]
        public async Task The_relay_keeps_the_case_of_ORCPT_and_ENVID()
        {

            var script = new SmtpServerScript();
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example> ENVID=Qq.Case.Mixed", [ "RCPT TO:<Bob.Smith@outbound.test> NOTIFY=FAILURE ORCPT=rfc822;Bob.Smith@outbound.test" ]);

            var transaction = script.Transactions.SingleOrDefault();

            Assert.That(transaction, Is.Not.Null, run.Explain(nextHop));
            Assert.Multiple(() => {
                Assert.That(transaction!.MailFromLine,  Does.Contain(" ENVID=Qq.Case.Mixed"),                                  run.Explain(nextHop));
                // The addr-type is an atom and has no case; the address is the one given.
                Assert.That(OrcptValues(script).Select(value => value[..value.IndexOf(';')].ToLowerInvariant() + value[value.IndexOf(';')..]),
                            Is.EqualTo(new[] { "rfc822;Bob.Smith@outbound.test" }),
                            run.Explain(nextHop));
            });

        }


        [Test(Description = "RFC 3461 §5.2.1 (d): the ORCPT a relay supplies is the recipient's address as it was given - with the case of its local-part (RFC 5321 §2.4)")]
        public async Task The_ORCPT_the_relay_writes_keeps_the_case_of_the_local_part()
        {

            var script = new SmtpServerScript();
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example>", [ "RCPT TO:<Bob.Smith@outbound.test> NOTIFY=FAILURE" ]);

            var addresses = OrcptValues(script).Select(value => value[(value.IndexOf(';') + 1)..]).ToArray();

            Assert.That(addresses, Has.All.EqualTo("Bob.Smith@outbound.test"), run.Explain(nextHop));

        }


        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\"; RFC 3464 §2.3.4: Final-Recipient - the bounce goes to the reverse-path as it was given, and names the recipient as it was given")]
        public async Task A_bounce_keeps_the_case_of_the_local_parts()
        {

            await using var nextHop = NextHopRefusing("550 5.1.1 No such user");

            var run    = await RelayThroughHermod(nextHop, "MAIL FROM:<John.Doe@client.example>", [ "RCPT TO:<Bob.Smith@outbound.test>" ]);
            var bounce = run.Reports.FirstOrDefault();

            Assert.That(bounce, Is.Not.Null, run.Explain(nextHop));
            Assert.Multiple(() => {
                Assert.That(bounce!.EnvelopeTo,     Is.EqualTo(new[] { "John.Doe@client.example" }), run.Explain(nextHop));
                Assert.That(bounce.MessageContent,  Does.Contain("Bob.Smith@outbound.test"),        run.Explain(nextHop));
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"for some hosts, the user \"smith\" is different from the user \"Smith\"\" - a message an application gives the relay for Smith and for smith is for two recipients, and goes to both")]
        [Property("Finding", "C-27")]
        public async Task A_message_for_recipients_that_differ_in_case_alone_goes_to_both()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);

            var result = await SendDirect(server, Envelope([ "Smith@outbound.test", "smith@outbound.test" ]));

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                          Is.EqualTo(SendStatus.Success),                                    Explain(server));
                Assert.That(script.Transactions.SelectMany(t => t.RcptToLines).Select(l => PathOf(l)), Is.EquivalentTo(new[] { "Smith@outbound.test", "smith@outbound.test" }), Explain(server));
            });

        }


        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\" - the relay sends a message an application gives it from and to the mailboxes as the message names them")]
        public async Task A_message_keeps_the_case_of_its_local_parts()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);

            var envelope = new EMailEnvelop(EMail.Parse([
                               "From: John.Doe@client.example",
                               "To: Bob.Smith@outbound.test",
                               "Subject: outbound conformance",
                               "Content-Type: text/plain; charset=utf-8",
                               "",
                               "hello"
                           ]));

            var result      = await SendDirect(server, envelope);
            var transaction = script.Transactions.SingleOrDefault();

            Assert.That(transaction, Is.Not.Null, Explain(server));
            Assert.Multiple(() => {
                Assert.That(result.Status,                                Is.EqualTo(SendStatus.Success),                 Explain(server));
                Assert.That(PathOf(transaction!.MailFromLine),            Is.EqualTo("John.Doe@client.example"),          Explain(server));
                Assert.That(transaction.RcptToLines.Select(l => PathOf(l)), Is.EqualTo(new[] { "Bob.Smith@outbound.test" }), Explain(server));
            });

        }

        #endregion

    }

}
