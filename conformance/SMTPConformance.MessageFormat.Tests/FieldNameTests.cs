using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The name of a header field an application sets, and the Message-ID it gives a message, as the
    /// builders of an <see cref="EMail"/> write them (RFC 5322 §2.2, §3.6.4). Their values are looked
    /// at in <see cref="EMailBuilderTests"/>.
    /// </summary>
    [TestFixture]
    public sealed class FieldNameTests
    {

        /// <summary>The header section written - or null where the field was refused.</summary>
        private static String[]? WrittenOrRefused(Action<TextEMailBuilder> Fill)
        {

            var builder = new TextEMailBuilder {
                              From           = new EMailAddress(SimpleEMailAddress.Parse("mary@example.net")),
                              Subject        = "Hi",
                              Text           = "Text.",
                              SecurityLevel  = EMailSecurity.none
                          };

            builder.To.Add(new EMailAddress(SimpleEMailAddress.Parse("john@example.org")));

            try
            {
                Fill(builder);
                return [.. String.Join("\r\n", builder.AsImmutable.ToText()).Split("\r\n").TakeWhile(line => line.Length > 0)];
            }
            catch (ArgumentException)
            {
                return null;
            }

        }


        #region E-98: the name of a field

        [TestCase("X-Note\r\nBcc",  Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(with a line break)")]
        [TestCase("X-Note: a\r\nX", Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(with a field before it)")]
        [TestCase("X:Note",         Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(with a colon)")]
        [TestCase("X Note",         Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(with a space)")]
        [TestCase("X-Gr\u00FCn",    Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(with a letter that is not US-ASCII)")]
        [TestCase("",               Category = TestCategories.KnownIssue, TestName = "The name of a field is a field name(empty)")]
        [Description("RFC 5322 §2.2: \"A field name MUST be composed of printable US-ASCII characters (i.e., characters that have values between 33 and 126, inclusive), except colon\" - a name with a line break is a field of its own before it, which whoever made the name chose; the builder refuses it, as MimeMessageBuilder does")]
        [Property("Finding", "E-98")]
        public void The_name_of_a_field_is_a_field_name(String Name)

            => Assert.That(WrittenOrRefused(builder => builder.SetEMailHeader(Name, "one")), Is.Null);


        [TestCase("X-Note")]
        [TestCase("X_Note.1/a")]
        [Description("RFC 5322 §2.2, a guard for E-98: every printable US-ASCII character but the colon is one of a field name")]
        [Property("Finding", "E-98")]
        public void A_field_name_is_written_as_it_is(String Name)

            => Assert.That(WrittenOrRefused(builder => builder.SetEMailHeader(Name, "one")), Does.Contain(Name + ": one"));

        #endregion

        #region E-99: the Message-ID of a message

        [TestCase("a b@example.net",        Category = TestCategories.KnownIssue)]
        [TestCase("J\u00F6rg@example.net",  Category = TestCategories.KnownIssue)]
        [TestCase("a<b@example.net",        Category = TestCategories.KnownIssue)]
        [Description("RFC 5322 §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS], id-left = dot-atom-text / obs-id-left - a space or a \"<\" is in none, and what is not US-ASCII is for a message in UTF-8 (RFC 6532 §3.3); the message is not written with it, and an answer could not name it. An In-Reply-To with such an id is left out (E-68); here, where the application gives the message its own, it is refused or another one is made")]
        [Property("Finding", "E-99")]
        public void The_Message_ID_of_a_message_is_a_msg_id(String MessageId)
        {

            var header = WrittenOrRefused(builder => builder.MessageId = Message_Id.Parse(MessageId));

            if (header is null)
                return;

            var written = header.Single(line => line.StartsWith("Message-ID:", StringComparison.OrdinalIgnoreCase));

            Assert.That(written, Does.Match("^Message-ID: <[!#-'*+\\-/-9=?A-Z^-~.]+@[!#-'*+\\-/-9=?A-Z^-~.]+>$"));

        }


        [TestCase("1.a+b@example.net")]
        [Description("RFC 5322 §3.6.4, a guard for E-99: a msg-id is written as it is")]
        [Property("Finding", "E-99")]
        public void A_msg_id_is_written_as_it_is(String MessageId)

            => Assert.That(WrittenOrRefused(builder => builder.MessageId = Message_Id.Parse(MessageId)), Does.Contain($"Message-ID: <{MessageId}>"));

        #endregion

        #region L-9: messages in messages

        [TestCase( 2)]
        [TestCase(30, Category = TestCategories.KnownIssue)]
        [Description("No requirement: a message that carries a message, which carries a message (RFC 2046 §5.2.1) is the same octets seen from each of them. The reader copied them at every level: 30 of them round 8 MB took 240 MB, a message of 50 MB would take more than a gigabyte")]
        [Property("Finding", "L-9")]
        public void A_message_in_a_message_is_not_copied(Int32 Levels)
        {

            const Int32 Size = 8 * 1024 * 1024;

            var header  = String.Concat(Enumerable.Repeat("Content-Type: message/rfc822\r\n\r\n", Levels)) + "Content-Type: text/plain\r\n\r\n";
            var raw     = new Byte[Size];
            Array.Fill(raw, (Byte) 'a');
            System.Text.Encoding.ASCII.GetBytes(header).CopyTo(raw, 0);

            var before  = GC.GetAllocatedBytesForCurrentThread();
            var message = MimeMessage.Parse(raw);
            var taken   = GC.GetAllocatedBytesForCurrentThread() - before;
            var inner   = message;

            for (var level = 0; level < Levels; level++)
                inner = inner.Root.EmbeddedMessage!;

            Assert.Multiple(() => {
                Assert.That(inner.TextBody?.RawBody.Length,  Is.EqualTo(Size - header.Length));
                Assert.That(taken / Size,                    Is.LessThan(4), $"{Levels} levels took {taken / 1024 / 1024} MB for a message of {Size / 1024 / 1024} MB");
            });

        }

        #endregion

    }

}
