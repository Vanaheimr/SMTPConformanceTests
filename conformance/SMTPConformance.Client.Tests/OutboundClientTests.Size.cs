using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The size of a relayed message: RFC 5321 §4.5.3.1.7, "SMTP client systems that will send large
    /// messages SHOULD utilize [the SIZE service extension] when possible", and what RFC 1870 §6 has
    /// it look like.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region The declared size of a message (O-59)

        private static readonly String[] WithSize    = [ "PIPELINING", "SIZE 1000000", "8BITMIME", "ENHANCEDSTATUSCODES" ];
        private static readonly String[] WithoutSize = [ "PIPELINING", "8BITMIME", "ENHANCEDSTATUSCODES" ];

        /// <summary>
        /// A body of lines, of the given number of octets and a little more.
        /// </summary>
        private static String BodyOf(Int32 Octets)
            => String.Join("\r\n", Enumerable.Repeat(new String('x', 70), Octets / 72 + 1));

        /// <summary>
        /// What SIZE= on MAIL says, null when it is not there.
        /// </summary>
        private static Int64? DeclaredSize(SmtpServerScript Script)
            => Script.Commands.Select(command => Regex.Match(command.Line, @"^MAIL FROM:.* SIZE=([0-9]{1,20})(?: |$)", RegexOptions.IgnoreCase)).
                               Where (match   => match.Success).
                               Select(match   => (Int64?) Int64.Parse(match.Groups[1].Value)).
                               FirstOrDefault();


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-59")]
        [Description("RFC 5321 §4.5.3.1.7: \"SMTP client systems that will send large messages SHOULD utilize it when possible\" - the SIZE extension; RFC 1870 §6: \"a SIZE parameter appears after the address\" - 100 kB to a next hop that offers SIZE")]
        public async Task A_relayed_message_is_declared_with_its_size()
        {

            var script = new SmtpServerScript { Extensions = WithSize };
            await using var server = ScriptedSmtpServer.Start(script);

            var result = await SendDirect(server, Envelope([ "you@outbound.test" ], BodyOf(100_000)));

            Assert.Multiple(() => {
                Assert.That(result.Status,         Is.EqualTo(SendStatus.Success),       $"{result.ResponseCode} {result.ResponseText}");
                // RFC 1870 §6: an estimate, "usually larger than the actual message size".
                Assert.That(DeclaredSize(script),  Is.InRange(100_000, 110_000),         String.Join("\n", script.Commands.Select(command => command.Line)));
            });

        }


        [Test(Description = "RFC 5321 §4.1.1.11: a server that does not recognize a parameter \"will return code 555\" - no SIZE= to a next hop without SIZE (a guard)")]
        [Property("Finding", "O-59")]
        public async Task No_size_is_declared_to_a_next_hop_without_SIZE()
        {

            var script = new SmtpServerScript { Extensions = WithoutSize };
            await using var server = ScriptedSmtpServer.Start(script);

            var result = await SendDirect(server, Envelope([ "you@outbound.test" ], BodyOf(100_000)));

            Assert.Multiple(() => {
                Assert.That(result.Status,         Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(DeclaredSize(script),  Is.Null,                        String.Join("\n", script.Commands.Select(command => command.Line)));
            });

        }

        #endregion

    }

}
