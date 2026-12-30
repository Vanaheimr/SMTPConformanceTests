using System.Globalization;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// RFC 5234 §2.3: "ABNF strings are case insensitive and the character set for these strings is
    /// US-ASCII" - the name of a header field is the same name in any case, under any culture the
    /// process runs in. What <see cref="EMail.Parse(IEnumerable{String})"/> reads, and what a read
    /// receipt (<see cref="EMail.CreateReadReceipt"/>) takes from the message, under the Turkish and
    /// the Azerbaijani culture, where the upper case of "i" is "İ" and the lower case of "I" is "ı",
    /// and under others.
    /// </summary>
    [TestFixture]
    public sealed class EMailCultureTests
    {

        #region Setup

        private static readonly EMailAddress Reader = new ("Bob", SimpleEMailAddress.Parse("bob@example.org"));

        /// <summary>
        /// What the action returns, run under the given culture - the current one restored after.
        /// </summary>
        internal static T Under<T>(String Culture, Func<T> Action)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {
                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);
                return Action();
            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

        private static EMail Message(params String[] Fields)
            => EMail.Parse([ "From: Alice <alice@example.com>", "To: bob@example.org", "Subject: Hi", .. Fields, "", "Hello." ]);

        /// <summary>
        /// The header section of the read receipt, or null when none was made.
        /// </summary>
        private static String[]? ReceiptHeader(EMail Message)
            => Message.CreateReadReceipt(Reader)?.ToText().TakeWhile(line => line.Length > 0).ToArray();

        #endregion


        #region E-34: a field of the message by its name, under every culture

        private static IEnumerable<TestCaseData> MessageIds()
        {

            static TestCaseData Case(String Culture, String Name)
                => new TestCaseData(Culture, Name).SetName($"EMail.Parse reads the {Name} field under {Culture}")
                                                  .SetProperty("Finding", "E-34");

            yield return Case("tr-TR",      "Message-ID");
            yield return Case("tr-TR",      "MESSAGE-ID");
            yield return Case("az-Latn-AZ", "Message-ID");

        }

        [TestCaseSource(nameof(MessageIds))]
        [Description("RFC 5322 §3.6.4: message-id = \"Message-ID:\" msg-id CRLF; RFC 5234 §2.3: \"ABNF strings are case insensitive and the character set for these strings is US-ASCII\" - a Message-ID field, in the spelling of the RFC or in capitals, is read under the Turkish and the Azerbaijani culture as under any other")]
        public void EMail_Parse_reads_the_Message_ID_under_every_culture(String Culture, String Name)
        {

            var id = Under(Culture, () => Message($"{Name}: <orig-1@example.com>").MessageId?.ToString());

            Assert.That(id, Is.EqualTo("orig-1@example.com"));

        }


        private static IEnumerable<TestCaseData> ImportanceFields()
        {

            static TestCaseData Case(String Culture, String Field)
                => new TestCaseData(Culture, Field).SetName($"The importance of a message with \"{Field}\" is high under {Culture}")
                                                   .SetProperty("Finding", "E-34");

            yield return Case("tr-TR",      "importance: high");
            yield return Case("tr-TR",      "X-PRIORITY: 1");

        }

        [TestCaseSource(nameof(ImportanceFields))]
        [Description("RFC 5322 §3.6.8: field-name = 1*ftext; RFC 5234 §2.3: \"ABNF strings are case insensitive\" - a field asked for by its name is found in any case under the Turkish culture as under any other")]
        public void A_field_is_found_by_its_name_in_any_case_under_every_culture(String Culture, String Field)
        {

            var importance = Under(Culture, () => Message(Field).Importance);

            Assert.That(importance, Is.EqualTo(MailImportance.High));

        }


        [TestCase("de-DE")]
        [TestCase("en-US")]
        [TestCase("")]
        [Description("RFC 5234 §2.3 - a Message-ID field in any case, and an Importance field in lower case, are read under the German, the US English and the invariant culture (a guard for E-34)")]
        [Property("Finding", "E-34")]
        public void Fields_are_read_by_their_names_in_any_case_under_other_cultures(String Culture)
        {

            Assert.Multiple(() => {
                Assert.That(Under(Culture, () => Message("Message-ID: <orig-1@example.com>").MessageId?.ToString()), Is.EqualTo("orig-1@example.com"));
                Assert.That(Under(Culture, () => Message("MESSAGE-ID: <orig-2@example.com>").MessageId?.ToString()), Is.EqualTo("orig-2@example.com"));
                Assert.That(Under(Culture, () => Message("importance: high").Importance),                              Is.EqualTo(MailImportance.High));
            });

        }

        #endregion

        #region K-16: what a read receipt takes from the message, under every culture

        [TestCase("tr-TR")]
        [TestCase("az-Latn-AZ")]
        [Description("RFC 8098 §2.1: \"A request for the receiving user agent to issue message disposition notifications is made by placing a Disposition-Notification-To header field into the message\"; RFC 5234 §2.3: \"ABNF strings are case insensitive\" - a request written in capitals is a request, and is answered, under the Turkish and the Azerbaijani culture as under any other")]
        [Property("Finding", "K-16")]
        public void A_request_written_in_capitals_is_answered_under_every_culture(String Culture)
        {

            var (requested, header) = Under(Culture, () => {
                                          var message = Message("Message-ID: <orig-1@example.com>", "DISPOSITION-NOTIFICATION-TO: alice@example.com");
                                          return (message.IsReadReceiptRequested, ReceiptHeader(message));
                                      });

            Assert.Multiple(() => {
                Assert.That(requested, Is.True);
                Assert.That(header,    Is.Not.Null.And.Contains("To: alice@example.com"));
            });

        }


        [TestCase("tr-TR")]
        [TestCase("az-Latn-AZ")]
        [Description("RFC 8098 §3.2.5: the Original-Message-ID field \"MUST be present if and only if the original message contained a Message-ID header field\"; RFC 5234 §2.3: \"ABNF strings are case insensitive\" - a message-id field in lower case is the Message-ID of the message, and the receipt names it, under the Turkish and the Azerbaijani culture as under any other")]
        [Property("Finding", "K-16")]
        public void The_receipt_names_the_Message_ID_written_in_lower_case_under_every_culture(String Culture)
        {

            var body = Under(Culture, () => Message("message-id: <orig-3@example.com>", "Disposition-Notification-To: alice@example.com").
                                                CreateReadReceipt(Reader)?.ToText().ToArray());

            Assert.That(body, Is.Not.Null.And.Contains("Original-Message-ID: <orig-3@example.com>"));

        }


        [TestCase("de-DE")]
        [TestCase("en-US")]
        [TestCase("")]
        [Description("RFC 8098 §2.1, §3.2.5 - a request in capitals is answered, and the receipt names a Message-ID written in lower case, under the German, the US English and the invariant culture (a guard for K-16)")]
        [Property("Finding", "K-16")]
        public void A_receipt_reads_its_fields_in_any_case_under_other_cultures(String Culture)
        {

            var header = Under(Culture, () => ReceiptHeader(Message("Message-ID: <orig-1@example.com>", "DISPOSITION-NOTIFICATION-TO: alice@example.com")));
            var body   = Under(Culture, () => Message("message-id: <orig-3@example.com>", "Disposition-Notification-To: alice@example.com").
                                                  CreateReadReceipt(Reader)?.ToText().ToArray());

            Assert.Multiple(() => {
                Assert.That(header, Is.Not.Null.And.Contains("To: alice@example.com"));
                Assert.That(body,   Is.Not.Null.And.Contains("Original-Message-ID: <orig-3@example.com>"));
            });

        }

        #endregion

    }

}
