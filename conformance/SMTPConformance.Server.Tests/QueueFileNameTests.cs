using NUnit.Framework;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.3.1.2: a message for a domain with a long name is relayed like any other - by
    /// a server whose queue is Hermod's own, files in a directory.
    /// </summary>
    [TestFixture]
    public sealed class QueueFileNameTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true, WithFileQueue = true };


        /// <summary>
        /// A domain name of that many octets, its labels of 63 octets at most.
        /// </summary>
        private static String DomainOf(Int32 Length)
        {

            var labels = Length - ".example".Length;
            var domain = String.Concat(Enumerable.Repeat(new String('d', 63) + ".", labels / 64)) + new String('d', labels % 64) + ".example";

            Assert.That(domain.Length, Is.EqualTo(Length),      "the domain the test meant to write");
            Assert.That(domain,        Does.Not.Contain(".."),  "the domain the test meant to write");

            return domain;

        }


        // 252 octets: "<b@", the domain and ">" are the 256 of a path (§4.5.3.1.3).
        [TestCase( 13,  TestName = "A_message_for_a_domain_with_a_long_name_is_queued(13 octets)")]
        [TestCase(150,  TestName = "A_message_for_a_domain_with_a_long_name_is_queued(150 octets)")]
        [TestCase(190,  TestName = "A_message_for_a_domain_with_a_long_name_is_queued(190 octets)")]
        [TestCase(252,  TestName = "A_message_for_a_domain_with_a_long_name_is_queued(252 octets)")]
        [Description("RFC 5321 §4.5.3.1: \"Every implementation MUST be able to receive objects of at least these sizes\" - §4.5.3.1.2: \"The maximum total length of a domain name or number is 255 octets\", §4.5.3.1.3: a path of 256. A message for a domain within these is queued for it, and answered with 250 - not with a 451 at every try, for a file name the file system does not take")]
        [Property("Finding", "S-95")]
        public async Task A_message_for_a_domain_with_a_long_name_is_queued(Int32 Length)
        {

            await using var client = await Server.ConnectSignedInAsync();

            var domain = DomainOf(Length);
            var marker = Marker();

            await client.CommandAsync("MAIL FROM:<alice@hermod.test>");
            var rcpt   = await client.CommandAsync($"RCPT TO:<b@{domain}>");
            var data   = await client.CommandAsync("DATA");
            Assert.That(data.Code, Is.EqualTo(354), Explain(client));

            await client.WriteRawAsync(RawSmtpClientExtensions.Message("alice@hermod.test", "b@friend.example", marker, "x") + ".\r\n");
            var final  = await client.TryReadReplyAsync();
            var queued = await Server.FileQueue!.GetPendingAsync();

            Assert.Multiple(() => {
                Assert.That(rcpt.Code,    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,  Is.EqualTo(250),  Explain(client));
                Assert.That(queued.Where(mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal)).Select(mail => mail.TargetDomain),
                            Is.EqualTo(new[] { domain }),   "what the queue holds" + Explain(client));
            });

        }

    }

}
