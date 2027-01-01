using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Which header fields a DKIM signature covers, when the configuration does not say so: those "that
    /// constitute the "core" of the message content" (RFC 6376 §5.4.1).
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region V-58: the fields a signature covers

        private const String RFC6376_5_4_1 = "RFC 6376 §5.4.1, recommended signature content: \"The basic rule for choosing fields to include is to select those fields that constitute the \"core\" of the message content. Hence, any replay attack will have to include these in order to have the signature succeed\"";

        /// <summary>
        /// The names in h= of the signature of a message with the given header fields, its configuration
        /// naming none, and the results of the signature.
        /// </summary>
        private static async Task<(String[] Signed, String Results)> SignedFields(params String[] Fields)
        {

            var key     = RsaKey("hermod.test");
            var letter  = Letter("news@hermod.test", "Hello.");
            var message = await SendSigned([ .. letter.TakeWhile(line => line.Length > 0), .. Fields, .. letter.SkipWhile(line => line.Length > 0) ],
                                           new DkimSigner(key.Config, new CapturingLogger()));
            var names   = Regex.Match(message, @"^DKIM-Signature:.*?;\s*h=(?<names>[^;]*);", RegexOptions.Singleline | RegexOptions.IgnoreCase).Groups["names"].Value;

            return ([ .. names.Split(':').Select(name => name.Trim().ToLowerInvariant()) ],
                    String.Join(", ", TestDkimVerifier.Verify(message, new Dictionary<String, String> { [key.RecordName] = key.Record })));

        }


        [Test(Description = "RFC 8058 §4: the List-Unsubscribe and List-Unsubscribe-Post header fields \"MUST be covered by the signature and included in the \"h=\" tag of a valid DKIM-Signature header field\" - without that, nobody offers the one-click unsubscription")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-58")]
        public async Task A_signature_covers_a_one_click_unsubscription()
        {

            var (signed, results) = await SignedFields("List-Unsubscribe: <https://hermod.test/unsubscribe/4711>",
                                                       "List-Unsubscribe-Post: List-Unsubscribe=One-Click");

            Assert.That(signed, Is.SupersetOf(new[] { "list-unsubscribe", "list-unsubscribe-post" }), $"h={String.Join(":", signed)}; {results}");

        }


        [TestCase("Reply-To: support@hermod.test",         TestName = "A signature covers the core of a message: Reply-To")]
        [TestCase("Cc: another@outbound.test",             TestName = "A signature covers the core of a message: Cc")]
        [TestCase("In-Reply-To: <1@outbound.test>",        TestName = "A signature covers the core of a message: In-Reply-To")]
        [TestCase("References: <1@outbound.test>",         TestName = "A signature covers the core of a message: References")]
        [TestCase("List-Id: News <news.hermod.test>",      TestName = "A signature covers the core of a message: List-Id")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-58")]
        [Description(RFC6376_5_4_1 + " - and the common examples are these. A recommendation, no requirement")]
        public async Task A_signature_covers_the_core_of_a_message(String Field)
        {

            var (signed, results) = await SignedFields(Field);

            Assert.That(signed, Does.Contain(Field[..Field.IndexOf(':')].ToLowerInvariant()), $"h={String.Join(":", signed)}; {results}");

        }


        [Test(Description = RFC6376_5_4_1 + "; \"The basic rule for choosing fields to exclude is to select those fields for which there are multiple fields with the same name and fields that are modified in transit\", as Received and Comments - a guard for V-58")]
        [Property("Finding", "V-58")]
        public async Task A_signature_covers_the_author_and_the_subject_and_no_trace()
        {

            var (signed, results) = await SignedFields("Received: from a.hermod.test by b.hermod.test; Thu, 19 Nov 2026 10:00:00 +0000", "Comments: none");

            Assert.Multiple(() => {
                Assert.That(signed,  Is.SupersetOf(new[] { "from", "to", "subject", "date" }),  results);
                Assert.That(signed,  Does.Not.Contain("received"),                              results);
                Assert.That(signed,  Does.Not.Contain("comments"),                              results);
            });

        }

        #endregion

    }

}
