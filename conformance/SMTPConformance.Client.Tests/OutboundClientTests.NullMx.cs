using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 7505: "To indicate that a domain does not accept email, it advertises a single MX RR ...
    /// with an RDATA section consisting of preference number 0 and a zero-length label, written in
    /// master files as ".", as the exchange domain" - the null MX, and what the relay makes of it:
    /// of a recipient's domain, and of the domain of a sender a bounce goes back to.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region The null MX (RFC 7505)

        private const String NoMail = "nomail.test";

        /// <summary>
        /// A DNS in which the domain publishes the null MX: "MX 0 .".
        /// </summary>
        private static StubDnsClient NullMx(String Domain = NoMail)
            => new StubDnsClient().Answer(Domain, DNSResourceRecordTypes.MX, MxRecord(Domain, 0, "."));

        /// <summary>
        /// A relay that finds its next hops through the given DNS - no smart host.
        /// </summary>
        private static SMTPOutboundClient ClientThrough(StubDnsClient Dns)
            => new (new SmtpOutboundConfig {
                        LocalHostname     = OwnName,
                        ConnectTimeoutMs  = 3_000,
                        ReadTimeoutMs     = 10_000,
                        WriteTimeoutMs    = 3_000
                    },
                    null, Dns, new CapturingLogger());

        private static IEnumerable<(String Name, DNSResourceRecordTypes Type)> AddressQueries(StubDnsClient Dns)
            => Dns.Queries.ToArray().Where(query => query.Type is DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA);


        [Test(Description = "RFC 7505 §4.1: \"It will discover on the first sending attempt that an address is not deliverable, avoiding queuing and retries\"; a recipient refused \"due to a domain's null MX record\" gets \"a 556 reply code [RFC7504] (Requested action not taken: domain does not accept mail) and a 5.1.10 enhanced status code (Permanent failure: Recipient address has null MX)\"")]
        public async Task A_domain_with_a_null_MX_is_a_permanent_failure_at_once()
        {

            var dns    = NullMx();
            var result = await Route(dns, NoMail);

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(SendStatus.PermFail),   $"{result.ResponseCode} {result.ResponseText}\n{Queries(dns)}");
                Assert.That(result.ResponseCode,  Is.EqualTo(556),                   $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(result.ResponseText,  Does.StartWith("5.1.10"),          $"{result.ResponseCode} {result.ResponseText}");
            });

        }


        [Test(Description = "RFC 7505 §3: \"Since \".\" is not a valid host name, a null MX record cannot be confused with an ordinary MX record\" - no host is looked up to connect to: not \".\", and not the domain itself, whose implicit MX (RFC 5321 §5.1) \"applies only if there are no MX records present\"")]
        public async Task A_domain_with_a_null_MX_has_no_host_to_connect_to()
        {

            var dns = NullMx();
            await Route(dns, NoMail);

            Assert.That(AddressQueries(dns), Is.Empty, Queries(dns));

        }


        [Test(Description = "RFC 7505 §4.1: null MX \"allows a mail system to report the delivery failure when the user sends the message, rather than hours or days later\" - a relayed message for a domain with a null MX fails at its first attempt, and its sender gets a bounce: Action failed, Status 5.1.10, and no Remote-MTA, since no remote MTA reported anything (RFC 3464 §2.3.5)")]
        public async Task A_relayed_message_for_a_domain_with_a_null_MX_bounces_at_its_first_attempt()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());

            var run    = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example>", [ $"RCPT TO:<you@{NoMail}>" ], Client: ClientThrough(NullMx()));
            var bounce = run.ReportsFor($"you@{NoMail}").FirstOrDefault()?.MessageContent;

            Assert.Multiple(() => {
                Assert.That(run.Relayed.Status,  Is.EqualTo(QueueItemStatus.Failed),       "not deferred for a retry" + run.Explain(nextHop));
                Assert.That(bounce,              Is.Not.Null,                              "the sender learns of it"  + run.Explain(nextHop));
                Assert.That(bounce,              Does.Match(@"(?im)^Action: *failed\r?$"), run.Explain(nextHop));
                Assert.That(bounce,              Does.Match(@"(?im)^Status: *5\.1\.10\r?$"), run.Explain(nextHop));
                Assert.That(bounce,              Does.Not.Match(@"(?im)^Remote-MTA:"),     run.Explain(nextHop));
            });

        }


        [Test(Description = "RFC 7505 §4.1: \"Senders of abusive mail often use forged undeliverable return addresses. Null MX allows Delivery Status Notifications (DSNs) and other attempted responses to such mail to be disposed of efficiently\"; RFC 5321 §3.6.3: \"SMTP servers MUST NOT send notification messages about problems transporting notification messages\" - a message from and to a domain with a null MX: the bounce to its sender fails at its first attempt, and nobody is notified of that")]
        public async Task A_bounce_to_a_domain_with_a_null_MX_is_disposed_of()
        {

            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();
            var bounces   = new BounceHandler(new SMTPServerConfig { Hostname = OwnName }, queue, logger);
            var processor = new QueueProcessor(queue, ClientThrough(NullMx()), bounces, new QueueProcessorConfig { DomainCooldownSeconds = 0 }, logger);

            await processor.StartAsync();

            // The public way in: MailSender queues the message; the bounce goes into the same queue.
            var envelope = new EMailEnvelop(EMail.Parse([
                               $"From: forged@{NoMail}",
                               $"To: you@{NoMail}",
                                "Subject: outbound conformance",
                                "Content-Type: text/plain; charset=utf-8",
                                "",
                                "hello"
                           ]));

            var id       = (await new MailSender(queue, logger).SendAsync(envelope)).Single();

            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(10) &&
                   queue.Queued.Any(mail => mail.Status is QueueItemStatus.Pending or QueueItemStatus.Processing) ||
                   deadline.Elapsed < TimeSpan.FromSeconds(1))
                await Task.Delay(50);

            await Task.Delay(300);      // let any further report be queued
            await processor.StopAsync();
            await processor.DisposeAsync();

            var bounce = queue.Queued.FirstOrDefault(mail => mail.EnvelopeFrom.Length == 0 && mail.EnvelopeTo.Contains($"forged@{NoMail}"));
            var queued = String.Join(Environment.NewLine, queue.Queued.Select(mail => $"<{mail.EnvelopeFrom}> to {String.Join(", ", mail.EnvelopeTo)}: {mail.Status}"));
            var why    = Environment.NewLine + queued + Environment.NewLine + logger;

            Assert.Multiple(() => {
                Assert.That(bounce,          Is.Not.Null,                            "the sender is sent a bounce" + why);
                Assert.That(bounce?.Status,  Is.EqualTo(QueueItemStatus.Failed),     "not deferred for a retry" + why);
                Assert.That(queue.Queued,    Has.Count.EqualTo(2),                   "the message and its bounce, no notification about the bounce" + why);
            });

        }

        #endregion

    }

}
