using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What the server takes of the DSN extension beyond the syntax of its parameters (RFC 3461):
    /// the command line it must be able to read (§5.4), and the characters an ENVID or an ORCPT
    /// may stand for once its xtext is decoded (§4.2, §4.4, §5.1).
    /// </summary>
    public sealed partial class DsnParameterTests
    {

        #region S-64: a command line of 1036 characters

        [Test(Description = "RFC 3461 §5.4: \"A conforming MTA MUST be able to accept SMTP command-lines which are at least 1036 characters long\" - a NOOP line of 1036 octets with its CR LF is read as a command")]
        [Property("Finding", "S-64")]
        public async Task A_command_line_of_1036_characters_is_accepted()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var line  = "NOOP " + new String('x', 1036 - "NOOP ".Length - 2);
            var reply = await client.CommandAsync(line);

            Assert.That(reply.Code, Is.EqualTo(250), $"{line.Length + 2} octets" + Explain(client));

        }


        [Test(Description = "RFC 3461 §5.4 (a guard): \"A conforming MTA MUST accept ESMTP parameters of at least the following sizes\" - ENVID of 100 characters on MAIL, NOTIFY of 28 and ORCPT of 500 on RCPT")]
        [Property("Finding", "S-64")]
        public async Task The_DSN_parameters_of_their_minimum_sizes_are_accepted()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var envid  = new String('e', 100);
            var orcpt  = "ORCPT=rfc822;" + new String('o', 500 - "ORCPT=rfc822;".Length - "@hermod.test".Length) + "@hermod.test";

            var mail   = await client.CommandAsync($"MAIL FROM:<sender@client.example> RET=HDRS ENVID={envid}");
            var rcpt   = await client.CommandAsync($"RCPT TO:<alice@hermod.test> NOTIFY=SUCCESS,FAILURE,DELAY {orcpt}");

            Assert.Multiple(() => {
                Assert.That(orcpt.Length,  Is.EqualTo(500));
                Assert.That(mail.Code,     Is.EqualTo(250), Explain(client));
                Assert.That(rcpt.Code,     Is.EqualTo(250), Explain(client));
            });

        }

        #endregion


        #region S-65: an ENVID or ORCPT that stands for characters it may not have

        [TestCase("a+0D+0Ab",  TestName = "An ENVID that stands for CR LF is refused with 501")]
        [TestCase("a+00b",     TestName = "An ENVID that stands for a NUL is refused with 501")]
        [TestCase("caf+C3+A9", TestName = "An ENVID that stands for octets beyond US-ASCII is refused with 501")]
        [Property("Finding", "S-65")]
        [Description("RFC 3461 §4.4: \"the value of the ENVID parameter prior to encoding as \"xtext\" MUST consist entirely of printable (graphic and white space) characters from the US-ASCII [4] repertoire\"; §5.1: \"if the associated esmtp-value is not valid (i.e., contains illegal characters), ... the server MUST issue the reply-code 501\"")]
        public async Task An_ENVID_that_stands_for_characters_it_may_not_have_is_refused(String Envid)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var reply = await client.CommandAsync($"MAIL FROM:<sender@client.example> ENVID={Envid}");

            Assert.That(reply.Code, Is.EqualTo(501), Explain(client));

        }


        [TestCase("rfc822;a+0D+0Ab@hermod.test", TestName = "An ORCPT that stands for CR LF is refused with 501")]
        [TestCase("rfc822;a+00b@hermod.test",    TestName = "An ORCPT that stands for a NUL is refused with 501")]
        [Property("Finding", "S-65")]
        [Description("RFC 3461 §4.2: \"the value of the original recipient address prior to encoding as \"xtext\" MUST consist entirely of printable (graphic and white space) characters from the US-ASCII [4] repertoire\"; §5.1: \"if any of the associated esmtp-values are not valid ... the server SHOULD issue the response \"501 syntax error in parameter\"\"")]
        public async Task An_ORCPT_that_stands_for_characters_it_may_not_have_is_refused(String Orcpt)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            await client.CommandAsync("MAIL FROM:<sender@client.example>");
            var reply = await client.CommandAsync($"RCPT TO:<alice@hermod.test> ORCPT={Orcpt}");

            Assert.That(reply.Code, Is.EqualTo(501), Explain(client));

        }


        [TestCase("MAIL FROM:<sender@client.example> ENVID=QQ+20314159+2B42",         TestName = "An ENVID that stands for a space and a plus sign is accepted")]
        [TestCase("RCPT TO:<alice@hermod.test> ORCPT=rfc822;alice+2Bdsn@hermod.test", TestName = "An ORCPT that stands for a plus sign is accepted")]
        [Property("Finding", "S-65")]
        [Description("RFC 3461 §4.2, §4.4 (a guard): printable US-ASCII, \"graphic and white space\", is what an ENVID and an ORCPT may stand for - a space and a \"+\", encoded as hexchar, are taken")]
        public async Task Printable_characters_encoded_as_hexchar_are_accepted(String Command)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var mail  = Command.StartsWith("MAIL") ? await client.CommandAsync(Command) : await client.CommandAsync("MAIL FROM:<sender@client.example>");
            var reply = Command.StartsWith("RCPT") ? await client.CommandAsync(Command) : mail;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));

        }

        #endregion

    }

}
