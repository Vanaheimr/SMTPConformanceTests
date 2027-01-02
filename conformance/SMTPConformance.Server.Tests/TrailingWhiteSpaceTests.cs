using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// White space between a command and its CR LF (RFC 5321 §4.1.1).
    /// </summary>
    [TestFixture]
    public sealed class TrailingWhiteSpaceTests : HermodServerTestBase
    {

        [TestCase("NOOP",                        "  ",  250)]
        [TestCase("NOOP",                        "\t",  250, Category = TestCategories.KnownIssue)]
        [TestCase("RSET",                        " ",   250)]
        [TestCase("RSET",                        "  ",  250, Category = TestCategories.KnownIssue)]
        [TestCase("RSET",                        "\t",  250, Category = TestCategories.KnownIssue)]
        [TestCase("EHLO client.example",         "  ",  250)]
        [TestCase("EHLO client.example",         "\t",  250)]
        [TestCase("MAIL FROM:<a@client.example>", " ",  250)]
        [TestCase("MAIL FROM:<a@client.example>", " \t ", 250)]
        [TestCase("MAIL FROM:<a@client.example> BODY=8BITMIME", "  ", 250)]
        [TestCase("MAIL FROM:<a@client.example> BODY=8BITMIME", "\t", 250)]
        [TestCase("HELP",                        "\t",  214, Category = TestCategories.KnownIssue)]
        [TestCase("QUIT",                        "\t",  221, Category = TestCategories.KnownIssue)]
        [Description("RFC 5321 §4.1.1: \"In the interest of improved interoperability, SMTP receivers SHOULD tolerate trailing white space before the terminating <CRLF>\" - white space is SP and HTAB")]
        [Property("Finding", "S-112")]
        public async Task White_space_behind_a_command_is_tolerated(String Command, String Space, Int32 Code)
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();
            var reply = await client.CommandAsync(Command + Space);

            Assert.That(reply.Code, Is.EqualTo(Code), Explain(client));

        }


        [TestCase(" ")]
        [TestCase("  ", Category = TestCategories.KnownIssue)]
        [TestCase("\t", Category = TestCategories.KnownIssue)]
        [Description("RFC 5321 §4.1.1: \"SMTP receivers SHOULD tolerate trailing white space before the terminating <CRLF>\" - behind DATA and the last parameter of RCPT as well: the message arrives")]
        [Property("Finding", "S-112")]
        public async Task White_space_behind_RCPT_and_DATA_is_tolerated(String Space)
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();
            await client.CommandAsync("MAIL FROM:<a@client.example>");
            var rcpt = await client.CommandAsync("RCPT TO:<bob@hermod.test> NOTIFY=NEVER" + Space);
            var data = await client.CommandAsync("DATA" + Space);

            Assert.Multiple(() => {
                Assert.That(rcpt.Code, Is.EqualTo(250), Explain(client));
                Assert.That(data.Code, Is.EqualTo(354), Explain(client));
            });

        }

    }

}
