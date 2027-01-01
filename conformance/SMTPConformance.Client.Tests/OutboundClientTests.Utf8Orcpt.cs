using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The ORCPT of a recipient in UTF-8, in a report (RFC 6533 §3): an address of the type "utf-8"
    /// may come with its characters written as "\x{F6}", and has an encoding of its own - not xtext.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region D-29: the Original-Recipient of an SMTPUTF8 message

        [TestCase(@"utf-8;j\x{F6}rg@outbound.test",         "utf-8;jörg@outbound.test",        Category = TestCategories.KnownIssue, TestName = "An ORCPT in unitext encoding is written in UTF-8: one character")]
        [TestCase(@"utf-8;\x{5F20}\x{4E09}@outbound.test",  "utf-8;张三@outbound.test",         Category = TestCategories.KnownIssue, TestName = "An ORCPT in unitext encoding is written in UTF-8: every character")]
        [TestCase(@"utf-8;j\x{F6}rg\x{2B}a@outbound.test",  "utf-8;jörg+a@outbound.test",      Category = TestCategories.KnownIssue, TestName = "An ORCPT in unitext encoding is written in UTF-8: a plus sign")]
        [TestCase( "utf-8;jörg@outbound.test",              "utf-8;jörg@outbound.test",                                              TestName = "An ORCPT in UTF-8 is written as it came")]
        [TestCase( "rfc822;joerg+2Ba@outbound.test",        "rfc822;joerg+a@outbound.test",                                          TestName = "An ORCPT of the type rfc822 in the same report is xtext and is decoded")]
        [Property("Finding", "D-29")]
        [Description("RFC 6533 §3: \"When the ORCPT parameter is placed in a message/global-delivery-status \"Original-Recipient:\" field, the utf-8-addr-xtext form of the UTF-8 address type SHOULD be converted to the utf-8-address form (see the ABNF below) by removing the unitext encoding\" - a SHOULD; RFC 3461 §6.3 (d): \"the Original-Recipient field MUST be supplied, with its value taken from the ORCPT parameter\"")]
        public async Task The_original_recipient_of_a_UTF_8_address_is_in_UTF_8(String Orcpt, String Expected)
        {

            await using var nextHop = NextHopRefusing("550 5.1.1 No such user");

            var run      = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example> SMTPUTF8", [ $"RCPT TO:<jörg@outbound.test> ORCPT={Orcpt}" ]);
            var bounce   = run.Reports.SingleOrDefault()?.MessageContent;

            Assert.That(bounce,                                            Is.Not.Null,                                                run.Explain(nextHop));
            Assert.That(bounce,                                            Does.Contain("Content-Type: message/global-delivery-status"), run.Explain(nextHop));
            Assert.That(StatusField(bounce!, "Original-Recipient")?.Replace(" ", ""), Is.EqualTo(Expected),                            run.Explain(nextHop));

        }

        #endregion

    }

}
