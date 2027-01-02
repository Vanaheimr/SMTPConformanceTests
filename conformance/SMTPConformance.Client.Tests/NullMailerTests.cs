using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The mailer that sends nothing and keeps what it was given (NullMailer), in the place of the
    /// submission client while an application is tested.
    /// </summary>
    [TestFixture]
    public sealed class NullMailerTests
    {

        private static EMail Mail(String Subject)
            => new TextEMailBuilder {
                   From       = EMailAddress.Parse("app@client.example"),
                   To         = EMailAddressListBuilder.Create(EMailAddress.Parse("you@outbound.test")),
                   Subject    = Subject,
                   MessageId  = Message_Id.Parse("one@client.example"),
                   Text       = "hello"
               }.AsImmutable;


        [Test(Description = "RFC 5322 §3.6.4: the Message-ID \"refers to a particular version of a particular message\" - and a message may be sent again, which RFC 5321 §4.5.4.1 is about. The submission client sends it as often as it is told to; the mailer that stands in for it says the same")]
        [Property("Finding", "C-50")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_message_may_be_sent_twice()
        {

            var mailer = new NullMailer();

            var first   = await mailer.Send(Mail("once"));
            var second  = await mailer.Send(Mail("once"));

            Assert.Multiple(() => {
                Assert.That(first,                          Is.EqualTo(MailSentStatus.ok));
                Assert.That(second,                         Is.EqualTo(MailSentStatus.ok));
                Assert.That(mailer.EMailEnvelops.Count(),   Is.EqualTo(2), "both are kept");
            });

        }


        [Test(Description = "What was sent is kept, and gone once cleared - a guard for C-50")]
        [Property("Finding", "C-50")]
        public async Task What_was_sent_is_kept_until_it_is_cleared()
        {

            var mailer = new NullMailer();

            var status  = await mailer.Send(Mail("once"));
            var kept    = mailer.EMailEnvelops.Count();
            mailer.Clear();

            Assert.Multiple(() => {
                Assert.That(status,                         Is.EqualTo(MailSentStatus.ok));
                Assert.That(kept,                           Is.EqualTo(1));
                Assert.That(mailer.EMailEnvelops.Count(),   Is.Zero);
            });

        }

    }

}
