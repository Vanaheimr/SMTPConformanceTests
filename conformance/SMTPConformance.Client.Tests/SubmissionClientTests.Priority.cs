using System.Globalization;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        #region Q-6: the MT-PRIORITY the client writes, under every culture

        /// <summary>
        /// Send one message with the given priority through a scripted server that announces
        /// MT-PRIORITY, the client running under the given culture: the MAIL line it sent.
        /// </summary>
        private static async Task<(String? MailFromLine, ScriptedSmtpServer Server)> SendWithPriority(String Culture, SByte Priority)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {

                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);

                var script  = new SmtpServerScript { Extensions = [ "PIPELINING", "8BITMIME", "ENHANCEDSTATUSCODES", "MT-PRIORITY" ] };
                var server  = ScriptedSmtpServer.Start(script);
                using var client = ClientFor(server);

                var envelope = new EMailEnvelop(EMail.Parse([ "From: app@client.example", "To: you@scripted.test", "Subject: client conformance", "", "hello" ])) {
                                   Priority = Priority
                               };

                await client.Send(envelope, NumberOfRetries: 0);
                await server.WhenIdleAsync();

                return (script.Transactions.SingleOrDefault()?.MailFromLine, server);

            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

        // Ordinally: a comparison under a culture would pass over a mark of direction.
        private static Boolean EndsWith(String? Line, String Ending)
            => Line is not null && Line.EndsWith(Ending, StringComparison.Ordinal);

        /// <summary>
        /// The line with what is not printable ASCII as U+ code points.
        /// </summary>
        private static String Visible(String? Line)
            => String.Concat((Line ?? "(none)").Select(c => c is >= ' ' and <= '~' ? c.ToString() : $"<U+{(Int32) c:X4}>"));

        private static IEnumerable<TestCaseData> CulturesOfAnotherMinusSign()
        {

            static TestCaseData Case(String Culture, String Sign)
                => new TestCaseData(Culture).SetName($"MT-PRIORITY=-3 is written with an ASCII hyphen-minus under {Culture}, whose minus sign is {Sign}")
                                            .SetProperty("Finding", "Q-6");

            yield return Case("sv-SE", "U+2212");
            yield return Case("he-IL", "U+200E U+002D");
            yield return Case("fa-IR", "U+200E U+2212");
            yield return Case("ar-SA", "U+061C U+002D");

        }

        [TestCaseSource(nameof(CulturesOfAnotherMinusSign))]
        [Description("RFC 6710 §7: priority-value = ([\"-\"] NZDIGIT) / \"0\"; RFC 5321 §4.1.2: esmtp-value = 1*(%d33-60 / %d62-126), \"any CHAR excluding \"=\", SP, and control characters\" - a priority of -3 goes on MAIL as \"MT-PRIORITY=-3\", in ASCII, whatever the minus sign of the culture the client runs in")]
        public async Task A_lowered_priority_is_written_in_ASCII_under_every_culture(String Culture)
        {

            var (mailFromLine, server) = await SendWithPriority(Culture, -3);
            await using var _ = server;

            Assert.That(EndsWith(mailFromLine, " MT-PRIORITY=-3"), Is.True, Visible(mailFromLine) + Explain(server));

        }

        [TestCase("",      -3, TestName = "MT-PRIORITY=-3 is written under the invariant culture (a guard for Q-6)")]
        [TestCase("de-DE", -3, TestName = "MT-PRIORITY=-3 is written under de-DE (a guard for Q-6)")]
        [TestCase("he-IL",  3, TestName = "MT-PRIORITY=3 is written under he-IL (a guard for Q-6)")]
        [Description("RFC 6710 §7: priority-value = ([\"-\"] NZDIGIT) / \"0\" - a priority goes on MAIL as the grammar writes it under a culture whose minus sign is the ASCII hyphen-minus, and a raised one under any")]
        [Property("Finding", "Q-6")]
        public async Task A_priority_is_written_as_the_grammar_has_it(String Culture, Int32 Priority)
        {

            var (mailFromLine, server) = await SendWithPriority(Culture, (SByte) Priority);
            await using var _ = server;

            Assert.That(EndsWith(mailFromLine, $" MT-PRIORITY={Priority.ToString(CultureInfo.InvariantCulture)}"), Is.True, Visible(mailFromLine) + Explain(server));

        }

        #endregion

    }

}
