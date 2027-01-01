using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A message with several DKIM signatures - its author's, and that of the service that sent it. RFC 8601
    /// §2.7.1: "The ability to report different DKIM results for a message with multiple signatures is described
    /// in [RFC6008]".
    /// </summary>
    public sealed partial class MessageAuthenticationTests
    {

        #region V-56: one result for several signatures

        [Test(Description = "RFC 8601 §2.7.1: \"The ability to report different DKIM results for a message with multiple signatures is described in [RFC6008]\"; RFC 6008 §4: header.b \"MUST be at least the first eight characters of the digital signature\" - no requirement to report every signature: what reads the field learns of one of them, and not that there was another")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-56")]
        public async Task Authentication_Results_has_a_result_for_every_signature()
        {

            using var author   = KeyFor("two.author.test");
            using var service  = KeyFor("two.service.test");

            var marker  = Marker();
            var message = service.Sign(author.Sign(Message("From: <news@two.author.test>\r\n", marker)));
            var (final, stored, explanation) = await Deliver("mx.two.service.test", "bounce@two.service.test", message, marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            Assert.Multiple(() => {
                Assert.That(Regex.Matches(results, "dkim=pass").Count,       Is.EqualTo(2),  results);
                Assert.That(Says(results, "header.d=two.author.test"),       Is.True,        results);
                Assert.That(Says(results, "header.d=two.service.test"),      Is.True,        results);
            });

        }


        [Test(Description = "RFC 8601 §2.7.1: a broken signature beside a valid one is a result of its own - as above, no requirement")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-56")]
        public async Task Authentication_Results_tells_a_broken_signature_from_a_valid_one()
        {

            using var author   = KeyFor("broken.author.test");
            using var service  = KeyFor("valid.service.test");

            var marker  = Marker();
            // The author signed another text: a list that added its footer, and signed what it sends.
            var message = service.Sign(author.Sign(Message("From: <news@broken.author.test>\r\n", marker)).Replace("Hello.\r\n", "Hello.\r\n-- \r\nThe list\r\n"));
            var (final, stored, explanation) = await Deliver("mx.valid.service.test", "bounce@valid.service.test", message, marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            Assert.Multiple(() => {
                Assert.That(results, Does.Match(@"dkim=pass[^;]*header\.d=valid\.service\.test"),  results);
                Assert.That(results, Does.Match(@"dkim=fail[^;]*header\.d=broken\.author\.test"),  results);
            });

        }


        [Test(Description = "RFC 8601 §2.7.1: one signature is one result - a guard for V-56")]
        [Property("Finding", "V-56")]
        public async Task Authentication_Results_has_one_result_for_one_signature()
        {

            using var author = KeyFor("single.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.single.author.test", "news@single.author.test",
                                                             author.Sign(Message("From: <news@single.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Code, Is.EqualTo(250), explanation);

            Assert.Multiple(() => {
                Assert.That(Regex.Matches(results, "dkim=").Count,         Is.EqualTo(1),  results);
                Assert.That(Says(results, "dkim=pass"),                     Is.True,        results);
                Assert.That(Says(results, "header.d=single.author.test"),   Is.True,        results);
            });

        }

        #endregion

    }

}
