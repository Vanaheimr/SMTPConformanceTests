using System.Globalization;
using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 6710 MT-PRIORITY on a server that runs under a culture whose minus sign is not the ASCII
    /// hyphen-minus - U+2212 under sv-SE, with a mark of direction before it under he-IL, fa-IR and
    /// ar-SA. A priority of -3 is read as -3 (§4.1: "the value of this parameter is the message
    /// priority") and written into the Received field as the grammar has it (§7: Pri = CFWS
    /// "PRIORITY" FWS priority-value; priority-value = (["-"] NZDIGIT) / "0").
    /// </summary>
    [TestFixture]
    public sealed class PriorityCultureTests
    {

        #region Setup

        /// <summary>
        /// The Received field of a message sent with MT-PRIORITY=-3 to a server that was started,
        /// and runs, under the given culture.
        /// </summary>
        private static async Task<(String Received, String MailReply, String Transcript)> ReceivedOfALoweredPriority(String Culture)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {

                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);

                await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { RequireAuthForRelay = false });

                var marker = $"prio-{Guid.NewGuid():N}";

                await using var client = await server.ConnectAndEhloAsync("mx.client.example");

                var mail = await client.CommandAsync("MAIL FROM:<sender@client.example> MT-PRIORITY=-3");
                await client.CommandAsync("RCPT TO:<alice@hermod.test>");
                await client.DataAsync($"Subject: {marker}\r\n\r\nno hurry\r\n");

                var stored   = await server.Storage.WaitForMarkerAsync(marker);
                var received = Regex.Match(stored?.Raw ?? "", @"^Received:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline).Groups["value"].Value;

                return (received, mail.ToString(), client.Transcript.ToString());

            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

        private static Boolean NamesPriorityMinus3(String Received)
            => Regex.IsMatch(Received, @"\sPRIORITY\s+-3(\s|;|$)");

        /// <summary>
        /// The field on one line, with what is not printable ASCII as U+ code points.
        /// </summary>
        private static String Visible(String Field)
            => String.Concat(Field.Replace("\r\n", " ").Select(c => c is >= ' ' and <= '~' ? c.ToString() : $"<U+{(Int32) c:X4}>"));

        #endregion


        #region Q-5: the priority the server reads, and writes, under every culture

        private static IEnumerable<TestCaseData> CulturesOfAnotherMinusSign()
        {

            static TestCaseData Case(String Culture, String Sign)
                => new TestCaseData(Culture).SetName($"MT-PRIORITY=-3 is the priority, and the Received field says PRIORITY -3, under {Culture}, whose minus sign is {Sign}")
                                            .SetProperty("Finding", "Q-5");

            yield return Case("sv-SE", "U+2212");
            yield return Case("he-IL", "U+200E U+002D");
            yield return Case("fa-IR", "U+200E U+2212");
            yield return Case("ar-SA", "U+061C U+002D");

        }

        [TestCaseSource(nameof(CulturesOfAnotherMinusSign))]
        [Description("RFC 6710 §4.1: \"If the sending SMTP client specified the MT-PRIORITY parameter to the MAIL FROM command, then the value of this parameter is the message priority\"; \"The server MAY, however, allow an untrusted source to lower its own message's priorities\"; §7: Pri = CFWS \"PRIORITY\" FWS priority-value, priority-value = ([\"-\"] NZDIGIT) / \"0\" - a server running under a culture whose minus sign is not the ASCII hyphen-minus takes MT-PRIORITY=-3 for -3 and writes PRIORITY -3, in ASCII, into the Received field")]
        public async Task A_lowered_priority_is_read_and_written_under_every_culture(String Culture)
        {

            var (received, mailReply, transcript) = await ReceivedOfALoweredPriority(Culture);

            Assert.Multiple(() => {
                Assert.That(NamesPriorityMinus3(received),  Is.True,                 "Received:" + Visible(received) + "\n" + transcript);
                Assert.That(mailReply,                      Does.Not.Contain("3.6"), "the priority is not changed (X.3.6)\n" + transcript);
            });

        }

        [TestCase("",      TestName = "MT-PRIORITY=-3 is the priority under the invariant culture (a guard for Q-5)")]
        [TestCase("de-DE", TestName = "MT-PRIORITY=-3 is the priority under de-DE (a guard for Q-5)")]
        [TestCase("en-US", TestName = "MT-PRIORITY=-3 is the priority under en-US (a guard for Q-5)")]
        [Description("RFC 6710 §4.1, §7 - under a culture whose minus sign is the ASCII hyphen-minus, MT-PRIORITY=-3 is the priority, and the Received field says PRIORITY -3")]
        [Property("Finding", "Q-5")]
        public async Task A_lowered_priority_is_read_and_written(String Culture)
        {

            var (received, _, transcript) = await ReceivedOfALoweredPriority(Culture);

            Assert.That(NamesPriorityMinus3(received), Is.True, "Received:" + Visible(received) + "\n" + transcript);

        }

        #endregion

    }

}
