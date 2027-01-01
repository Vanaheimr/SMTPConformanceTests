using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// Authentication-Results fields that claim to be this server's and are not written as RFC 8601
    /// §2.2 has them: what §5 has an MTA delete is the field "that claims, by virtue of its
    /// authentication service identifier, to have been added within its trust boundary" - and the
    /// identifier is the first thing in it, whatever follows. A reader that is less strict than the
    /// grammar takes such a field for the server's.
    /// </summary>
    public sealed partial class MessageAuthenticationTests
    {

        #region S-105: a field of this server that is not well-formed (RFC 8601 §5)

        private async Task<IReadOnlyList<String>> FieldsAfter(String Forged)
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "sender@client.example",
                                                             $"Authentication-Results: {Forged}\r\n" + Message("From: <ceo@bank.example>\r\n", marker), marker);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            return [ .. AllAuthenticationResults(stored) ];

        }


        [TestCase("mx.hermod.test dmarc=pass header.from=bank.example",    TestName = "A forged Authentication-Results field of this server is removed: no semicolon behind the authserv-id", Category = TestCategories.KnownIssue)]
        [TestCase("mx.hermod.test 1 dmarc=pass header.from=bank.example",  TestName = "A forged Authentication-Results field of this server is removed: no semicolon behind the version",      Category = TestCategories.KnownIssue)]
        [TestCase("mx.hermod.test v1; dmarc=pass header.from=bank.example", TestName = "A forged Authentication-Results field of this server is removed: a version that is no number",       Category = TestCategories.KnownIssue)]
        [TestCase("mx.hermod.test, dmarc=pass header.from=bank.example",   TestName = "A forged Authentication-Results field of this server is removed: a comma for the semicolon",         Category = TestCategories.KnownIssue)]
        [Property("Finding", "S-105")]
        [Description("RFC 8601 §5: \"any MTA conforming to this specification MUST delete any discovered instance of this header field that claims, by virtue of its authentication service identifier, to have been added within its trust boundary but that did not come directly from another trusted MTA\" - a field that begins with the identifier of this server and goes on in another way than §2.2 has it")]
        public async Task A_forged_field_of_this_server_is_removed_when_it_is_not_well_formed(String Forged)
        {

            var fields = await FieldsAfter(Forged);

            Assert.That(fields.Where(field => field.Contains("dmarc=pass")), Is.Empty,
                        "nothing says in the name of mx.hermod.test what this server did not find: " + String.Join(" | ", fields));

        }


        [TestCase("mx.elsewhere.example dmarc=pass header.from=bank.example",                 TestName = "An Authentication-Results field that is not well-formed stays when it is of another server")]
        [TestCase("mx.hermod.test.elsewhere.example; dmarc=pass header.from=bank.example",    TestName = "An Authentication-Results field stays when its authserv-id only begins as this server's")]
        [Property("Finding", "S-105")]
        [Description("RFC 8601 §5: what an MTA deletes is a field that claims to be of its own trust boundary - a field of another server says nothing of it, and a signature may cover it; guards for S-105")]
        public async Task A_field_of_another_server_stays(String Field)
        {

            var fields = await FieldsAfter(Field);

            Assert.That(fields, Has.One.Contains("dmarc=pass"), String.Join(" | ", fields));

        }

        #endregion

    }

}
