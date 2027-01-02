using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// Internationalized domain names (IDNA, RFC 5890) where the server meets them: a domain of
    /// an SMTPUTF8 transaction may come in U-labels ("bücher.test") or in A-labels
    /// ("xn--bcher-kva.test"), and both are one domain. RFC 6531 §3.2: "Any domain name to be
    /// looked up in the DNS MUST conform to and be processed as specified for Internationalizing
    /// Domain Names in Applications (IDNA) [RFC5890]. When doing lookups, the SMTPUTF8-aware SMTP
    /// client or server MUST either use a Unicode-aware DNS library, or transform the
    /// internationalized domain name to A-label form". RFC 8616 says the same of SPF, DKIM and
    /// DMARC: what is in the DNS is in A-labels.
    /// </summary>
    [TestFixture]
    public sealed class InternationalizedDomainTests : HermodServerTestBase
    {

        #region Setup

        private void Txt(String Name, String Text)
            => Server.Dns.Answer(Name, DNSResourceRecordTypes.TXT,
                                 new TXT(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), Text));

        private static String Message(String From, String Marker)

            => $"From: <{From}>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               $"Subject: {Marker}\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@client.example>\r\n" +
               "Date: Thu, 19 Nov 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello.\r\n";

        /// <summary>
        /// One SMTPUTF8 transaction to alice: the reply to the end of data, the Authentication-Results
        /// of the message as stored if it was, and the wire transcript with the DNS queries.
        /// </summary>
        private async Task<(SmtpReply? Final, String Results, String Explanation)> Deliver(String MailFrom, String Message, String Marker)
        {

            await using var client = await Server.ConnectAndEhloAsync("mx.client.example");

            var mail = await client.CommandAsync($"MAIL FROM:<{MailFrom}> SMTPUTF8");
            var rcpt = await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            Assert.That(mail.Code, Is.EqualTo(250), Explain(client));
            Assert.That(rcpt.Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(Message);
            var stored     = final?.Code == 250 ? await Server.Storage.WaitForMarkerAsync(Marker) : null;

            var results    = stored is null
                                 ? ""
                                 : Regex.Match(stored.Raw, @"^Authentication-Results:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline | RegexOptions.IgnoreCase) is { Success: true } match
                                       ? Regex.Replace(match.Groups["value"].Value.Replace("\r\n", ""), @"\s+", " ").Trim()
                                       : "";

            return (final, results, $"\nAuthentication-Results: {results}\nDNS queries: {Queries()}{Explain(client)}");

        }

        private String Queries()
            => String.Join(", ", Server.Dns.Queries.Select(query => $"{query.Name}/{query.Type}"));

        private static Boolean Says(String AuthenticationResults, String Result)
            => Regex.IsMatch(AuthenticationResults, $@"(^|[;\s]){Regex.Escape(Result)}([;\s]|$)", RegexOptions.IgnoreCase);

        #endregion


        #region V-23: SPF of a sender domain in U-labels

        // RFC 8616 §4: "An IDN in MAIL FROM can be either U-labels or A-labels. All U-labels MUST be
        // converted to A-labels before being used for an SPF validation. This includes both the
        // labels in the name used for the original DNS lookup, described in Section 3 of [RFC7208],
        // and those used in the macro expansion of domain-spec, described in Section 7."

        [Test(Description = "RFC 8616 §4: MAIL FROM in U-labels - the SPF record is the A-label's, and it passes the client it lists")]
        [Property("Finding", "V-23")]
        public async Task SPF_of_a_sender_domain_in_U_labels_is_the_record_of_its_A_labels()
        {

            Txt("pass.xn--bcher-kva.test", "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@pass.bücher.test", Message("news@client.example", marker), marker);

            Assert.Multiple(() => {
                Assert.That(final?.Code,               Is.EqualTo(250), explanation);
                Assert.That(Says(results, "spf=pass"),  Is.True,         explanation);
            });

        }


        [Test(Description = "RFC 8616 §4, RFC 7208 §8.4: MAIL FROM in U-labels, from a client its A-label's record does not list (-all) - SPF fails, as it does for the A-labels, and is not \"none\"")]
        [Property("Finding", "V-23")]
        public async Task SPF_fail_of_a_sender_domain_in_U_labels_is_not_lost()
        {

            Txt("fail.xn--bcher-kva.test", "v=spf1 -all");

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@fail.bücher.test", Message("news@client.example", marker), marker);

            Assert.That(final?.Class == 5 || Says(results, "spf=fail"), Is.True, explanation);

        }


        [Test(Description = "RFC 8616 §4: the U-labels of %{d} are A-labels in the macro expansion too - a:%{d} is the A record of the A-labels")]
        [Property("Finding", "V-23")]
        public async Task The_macro_of_a_sender_domain_in_U_labels_expands_to_A_labels()
        {

            Txt("macro.xn--bcher-kva.test", "v=spf1 a:%{d} -all");
            Server.Dns.Answer("macro.xn--bcher-kva.test", DNSResourceRecordTypes.A,
                              new A(DomainName.Parse("macro.xn--bcher-kva.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@macro.bücher.test", Message("news@client.example", marker), marker);

            Assert.Multiple(() => {
                Assert.That(final?.Code,               Is.EqualTo(250), explanation);
                Assert.That(Says(results, "spf=pass"),  Is.True,         explanation);
            });

        }


        [Test(Description = "RFC 7208 §4: MAIL FROM in A-labels - the record is found and passes (a guard)")]
        [Property("Finding", "V-23")]
        public async Task SPF_of_a_sender_domain_in_A_labels_passes()
        {

            Txt("guard.xn--bcher-kva.test", "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@guard.xn--bcher-kva.test", Message("news@client.example", marker), marker);

            Assert.That(Says(results, "spf=pass"), Is.True, explanation);

        }

        #endregion

        #region V-24: DKIM, d= in U-labels

        // RFC 8616 §5: in internationalized message header fields "IDNs SHOULD be represented as
        // U-labels" in d=, i= and s=, and RFC 8616 §3: "When a domain name found in a mail header
        // field includes U-labels, those labels are translated to A-labels before being looked up
        // in the DNS, as described in [RFC5891]."

        [Test(Description = "RFC 8616 §5, §3: a signature with d= in U-labels - its key is the record at selector._domainkey of the A-labels, and the signature passes")]
        [Property("Finding", "V-24")]
        public async Task A_signature_with_d_in_U_labels_is_verified_with_the_key_of_its_A_labels()
        {

            using var key = new TestDkimKey("sig.bücher.test");
            Server.Dns.Answer("test._domainkey.sig.xn--bcher-kva.test", DNSResourceRecordTypes.TXT, key.Record());

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@client.example", key.Sign(Message("ceo@sig.bücher.test", marker)), marker);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250), explanation);
                Assert.That(Says(results, "dkim=pass"),  Is.True,         explanation);
            });

        }


        [Test(Description = "RFC 6376 §3.5: a signature with d= in A-labels on an internationalized message passes (a guard)")]
        [Property("Finding", "V-24")]
        public async Task A_signature_with_d_in_A_labels_on_an_internationalized_message_passes()
        {

            using var key = new TestDkimKey("asig.xn--bcher-kva.test");
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());

            var marker = Marker();
            var (_, results, explanation) = await Deliver("news@client.example", key.Sign(Message("ceo@asig.bücher.test", marker)), marker);

            Assert.That(Says(results, "dkim=pass"), Is.True, explanation);

        }

        #endregion

        #region V-25: DMARC of an author domain in U-labels

        // RFC 8616 §6: RFC 7489 §6.6.1 "is updated to say that all U-labels in the domain are
        // converted to A-labels before further processing."

        /// <summary>
        /// Whether p=reject is what the server went by: it refused the message, or - p=reject alone
        /// refuses nothing (RFC 9989 §7.4, V-50) - took it with that result.
        /// </summary>
        private static Boolean AppliesReject(SmtpReply? Final, String Results)
            => Final?.Class == 5 || (Says(Results, "dmarc=fail") && Results.Contains("p=reject"));

        [Test(Description = "RFC 8616 §6, RFC 7489 §6.6.3: the policy of an author domain in U-labels is the record of its A-labels - its p=reject is applied, not the p=none of the organizational domain")]
        [Property("Finding", "V-25")]
        public async Task The_policy_of_an_author_domain_in_U_labels_is_the_record_of_its_A_labels()
        {

            Txt("_dmarc.shop.xn--bcher-kva.test", "v=DMARC1; p=reject");
            Txt("_dmarc.xn--bcher-kva.test",      "v=DMARC1; p=none");

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@client.example", Message("ceo@shop.bücher.test", marker), marker);

            Assert.That(AppliesReject(final, results), Is.True, "an unauthenticated author domain with p=reject" + explanation + results);

        }


        [Test(Description = "RFC 8616 §6, RFC 7489 §3.1.1: strict alignment compares the author domain in A-labels - a signature of the same domain in A-labels is aligned, and DMARC passes")]
        [Property("Finding", "V-25")]
        public async Task Strict_alignment_compares_an_author_domain_in_U_labels_by_its_A_labels()
        {

            Txt("_dmarc.strict.xn--bcher-kva.test", "v=DMARC1; p=reject; adkim=s");

            using var key = new TestDkimKey("strict.xn--bcher-kva.test");
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@client.example", key.Sign(Message("ceo@strict.bücher.test", marker)), marker);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                 Is.EqualTo(250), explanation);
                Assert.That(Says(results, "dmarc=pass"),  Is.True,         explanation);
            });

        }


        [Test(Description = "RFC 7489 §6.6.3: the policy of the organizational domain applies to an author domain in U-labels without its own (a guard)")]
        [Property("Finding", "V-25")]
        public async Task The_organizational_policy_applies_to_an_author_domain_in_U_labels()
        {

            Txt("_dmarc.xn--bcher-kva.test", "v=DMARC1; p=reject");

            var marker = Marker();
            var (final, results, explanation) = await Deliver("news@client.example", Message("ceo@org.bücher.test", marker), marker);

            Assert.That(AppliesReject(final, results), Is.True, explanation + results);

        }

        #endregion

        #region S-83: a domain that is no U-label (RFC 6531 §3.3, RFC 5890 §2.3.2.1, RFC 5891 §5.4)

        // RFC 6531 §3.3: sub-domain =/ U-label, "imported from RFC 5890, Section 2.3.2.1". RFC 5890
        // §2.3.2.1: a U-label is "an IDNA-valid string of Unicode characters, in Normalization Form
        // C (NFC)", "subject to the constraints about permitted characters" of the Protocol and the
        // Tables; and "an A-label A1 must be capable of being produced by conversion from a U-label
        // U1, and that U-label U1 must be capable of being produced by conversion from A-label A1".
        // RFC 5891 §5.4: "Putative U-labels with any of the following characteristics MUST be
        // rejected prior to DNS lookup: Labels that are not in NFC", "Labels containing prohibited
        // code points, i.e., those that are assigned to the "DISALLOWED" category of the Tables
        // document". The mapping of user input (RFC 5891 §5.1, §5.2; RFC 5895) is a matter of the
        // application a user types into - not of the protocol: a domain on the wire is in U-labels
        // or it is none, and "hermod。test" is not "hermod.test".
        private static IEnumerable<TestCaseData> NoULabels()
        {

            TestCaseData Case(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why})")
                                            .SetProperty("Finding", "S-83");

            yield return Case("RCPT TO:<alice@\uFF48\uFF45\uFF52\uFF4D\uFF4F\uFF44.test>", "fullwidth letters, DISALLOWED");
            yield return Case("RCPT TO:<alice@hermod\u3002test>",                         "an IDEOGRAPHIC FULL STOP in a label, DISALLOWED");
            yield return Case("RCPT TO:<alice@hermod\uFF0Etest>",                         "a FULLWIDTH FULL STOP in a label, DISALLOWED");
            yield return Case("RCPT TO:<alice@her\u00ADmod.test>",                        "a SOFT HYPHEN, DISALLOWED");
            yield return Case("RCPT TO:<alice@B\u00DCCHER.test>",                         "a capital letter, DISALLOWED");
            yield return Case("RCPT TO:<alice@bu\u0308cher.test>",                        "not in NFC");
            yield return Case("MAIL FROM:<news@\uFF43\uFF4C\uFF49\uFF45\uFF4E\uFF54.example> SMTPUTF8", "fullwidth letters, DISALLOWED");
            yield return Case("MAIL FROM:<news@client\u3002example> SMTPUTF8",            "an IDEOGRAPHIC FULL STOP in a label, DISALLOWED");

            // S-106: what the mapping leaves as it is, and is DISALLOWED all the same.
            static TestCaseData Disallowed(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why})")
                                            .SetProperty("Finding", "S-106");

            yield return Disallowed("MAIL FROM:<news@i\u2665.example> SMTPUTF8",              "a BLACK HEART SUIT, a symbol - DISALLOWED");
            yield return Disallowed("MAIL FROM:<news@client.\U0001F600.example> SMTPUTF8",    "an emoji, a symbol - DISALLOWED");
            yield return Disallowed("MAIL FROM:<news@client\u2014mail.example> SMTPUTF8",     "an EM DASH, punctuation - DISALLOWED");
            yield return Disallowed("MAIL FROM:<news@client\u2019s.example> SMTPUTF8",        "a RIGHT SINGLE QUOTATION MARK, punctuation - DISALLOWED");
            yield return Disallowed("MAIL FROM:<news@10\u20AC.example> SMTPUTF8",             "a EURO SIGN, a currency symbol - DISALLOWED");

            // The neighbours a mapping refuses, and always did.
            static TestCaseData Refused(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why}, a guard)")
                                            .SetProperty("Finding", "S-106");

            yield return Refused("MAIL FROM:<news@\u0301client.example> SMTPUTF8",  "a label that begins with a combining mark");
            yield return Refused("MAIL FROM:<news@cli\u200Dent.example> SMTPUTF8",  "a ZERO WIDTH JOINER outside its context");
            yield return Refused("MAIL FROM:<news@ab--\u00FC.example> SMTPUTF8",    "hyphens in the third and fourth place");

            // S-114: RFC 5891 §5.4: "the application SHOULD apply the following test. Verification that
            // the string is compliant with the requirements for right-to-left characters specified in
            // the Bidi document [RFC5893]".
            static TestCaseData Bidi(String Command, String Why, Boolean Open = true)
            {
                var test = new TestCaseData(Command).SetName($"\"{Command}\" ({Why})").SetProperty("Finding", "S-114");
                return Open ? test.SetCategory(TestCategories.KnownIssue) : test;
            }

            yield return Bidi("MAIL FROM:<news@1\u05D0\u05D1.example> SMTPUTF8",        "a right-to-left label that begins with a digit, RFC 5893 §2 rule 1");
            yield return Bidi("MAIL FROM:<news@\u05D0mail\u05D1.example> SMTPUTF8",     "Latin letters in a right-to-left label, RFC 5893 §2 rule 2");
            yield return Bidi("MAIL FROM:<news@mail\u05D0.example> SMTPUTF8",           "a Hebrew letter in a left-to-right label, RFC 5893 §2 rule 5");
            yield return Bidi("MAIL FROM:<news@\u06271\u0662.example> SMTPUTF8",        "European and Arabic-Indic digits in one label, RFC 5893 §2 rule 4");

            // S-115: RFC 5892 §2.4: "D: Block(cp) is in {Combining Diacritical Marks for Symbols, Musical
            // Symbols, Ancient Greek Musical Notation}", and §3: "Else If .cp. .in. IgnorableBlocks Then
            // DISALLOWED" - before the letters, the digits and the marks, which are PVALID.
            static TestCaseData Ignorable(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why})")
                                            .SetProperty("Finding", "S-115")
                                            .SetCategory(TestCategories.KnownIssue);

            yield return Ignorable("MAIL FROM:<news@client\u20D0.example> SMTPUTF8",      "a mark for symbols, a harpoon above the letter - DISALLOWED");
            yield return Ignorable("MAIL FROM:<news@client\U0001D165.example> SMTPUTF8",  "a mark for music, the stem of a note - DISALLOWED");
            yield return Ignorable("MAIL FROM:<news@client\U0001D242.example> SMTPUTF8",  "a mark of the Greek notation of music - DISALLOWED");

        }

        private static IEnumerable<TestCaseData> ULabels()
        {

            TestCaseData Case(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why})")
                                            .SetProperty("Finding", "S-83");

            yield return Case("RCPT TO:<alice@b\u00FCcher.test>",       "U-labels, a guard");
            yield return Case("RCPT TO:<alice@stra\u00DFe.test>",       "a SHARP S, PVALID - a guard");
            yield return Case("RCPT TO:<alice@xn--bcher-kva.test>",     "A-labels, a guard");
            yield return Case("RCPT TO:<alice@HERMOD.TEST>",            "LDH labels in capitals, a guard");
            yield return Case("MAIL FROM:<news@b\u00FCcher.example> SMTPUTF8", "U-labels, a guard");

            static TestCaseData Valid(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why}, a guard)")
                                            .SetProperty("Finding", "S-106");

            yield return Valid("MAIL FROM:<news@\u03B2\u03CC\u03BB\u03BF\u03C2.example> SMTPUTF8",        "Greek, with a FINAL SIGMA");
            yield return Valid("MAIL FROM:<news@\u0646\u0627\u0645\u0647\u200C\u0627\u06CC.example> SMTPUTF8",  "a ZERO WIDTH NON-JOINER in its context");
            yield return Valid("MAIL FROM:<news@l\u00B7l.example> SMTPUTF8",                          "a MIDDLE DOT between two l");
            yield return Valid("MAIL FROM:<news@\u30CF\u30FC\u30C8.example> SMTPUTF8",                "Katakana");
            yield return Valid("MAIL FROM:<news@\u4F8B\u3048.example> SMTPUTF8",                      "a Han character and Hiragana");
            yield return Valid("MAIL FROM:<news@\u0909\u0926\u093E\u0939\u0930\u0923.example> SMTPUTF8",  "Devanagari, with a vowel sign");

            static TestCaseData Bidi(String Command, String Why)
                => new TestCaseData(Command).SetName($"\"{Command}\" ({Why}, a guard)")
                                            .SetProperty("Finding", "S-114");

            yield return Bidi("MAIL FROM:<news@\u05D0\u05D1.example> SMTPUTF8",         "Hebrew");
            yield return Bidi("MAIL FROM:<news@\u05D0\u05D11.example> SMTPUTF8",        "Hebrew that ends in a digit");
            yield return Bidi("MAIL FROM:<news@\u0627\u0662.example> SMTPUTF8",        "Arabic that ends in an Arabic-Indic digit");
            yield return Bidi("MAIL FROM:<news@mail.\u05D0\u05D1.example> SMTPUTF8",    "Hebrew behind a label in ASCII");

        }

        /// <summary>
        /// The reply to MAIL or RCPT, of a server whose local domains are hermod.test, bücher.test
        /// and straße.test, in an SMTPUTF8 transaction.
        /// </summary>
        private async Task<(SmtpReply Reply, String Explanation)> ReplyTo(String Command)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new() { LocalDomains = [ "hermod.test", "b\u00FCcher.test", "stra\u00DFe.test" ] });
            await using var client = await server.ConnectAndEhloAsync("mx.client.example");

            if (Command.StartsWith("RCPT", StringComparison.Ordinal))
            {
                var mail = await client.CommandAsync("MAIL FROM:<news@client.example> SMTPUTF8");
                Assert.That(mail.Code, Is.EqualTo(250), Explain(client));
            }

            var reply = await client.CommandAsync(Command);

            return (reply, Explain(client));

        }


        [TestCaseSource(nameof(NoULabels))]
        [Description("RFC 6531 §3.3: sub-domain =/ U-label; RFC 5890 §2.3.2.1, RFC 5891 §5.4: a label not in NFC or with a DISALLOWED code point is no U-label, and \"MUST be rejected prior to DNS lookup\" - a path whose domain is none is refused, not taken for the domain a mapping would make of it")]
        public async Task A_domain_that_is_no_U_label_is_refused(String Command)
        {

            var (reply, explanation) = await ReplyTo(Command);

            Assert.That(reply.Code, Is.InRange(500, 599), explanation);

        }


        [TestCaseSource(nameof(ULabels))]
        [Description("RFC 6531 §3.3, RFC 5890 §2.3.2.1: a domain in U-labels, A-labels or LDH labels is a domain - taken")]
        public async Task A_domain_in_U_labels_or_A_labels_is_taken(String Command)
        {

            var (reply, explanation) = await ReplyTo(Command);

            Assert.That(reply.Code, Is.EqualTo(250), explanation);

        }

        #endregion

        #region S-117: without ICU, in the globalization-invariant mode of .NET

        [TestCase(true,  Category = TestCategories.KnownIssue, TestName = "What is a U-label is the same: also where .NET has no ICU")]
        [TestCase(false,                                       TestName = "What is a U-label is the same: also in a process of its own (a guard)")]
        [Description("RFC 5890 §2.3.2.1, RFC 5891 §5.4: what a U-label is, the RFCs say, and not the machine the server runs on: the cases of S-83, S-106 and S-114 that are right, once more")]
        [Property("Finding", "S-117")]
        public async Task What_is_a_U_label_is_the_same_without_ICU(Boolean Invariant)
        {

            var result = await GlobalizationMode.RunTests(typeof(InternationalizedDomainTests).Assembly, "(Finding=S-83|Finding=S-106|Finding=S-114)&TestCategory!=KnownIssue", Invariant);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(result.Passed + result.Failed, Is.GreaterThan(10), result.Output);
                Assert.That(result.Failed,                 Is.Zero,            result.Output);
            }

        }

        #endregion


        #region S-35: a local domain in the other form

        public static IEnumerable<TestCaseData> LocalDomainForms()
        {

            // RFC 6531 §3.7: "When RFC 5321 specifies a domain name, the internationalized domain name
            // SHOULD be in U-label form if the SMTPUTF8 extension is supported; otherwise, it SHOULD be
            // in A-label form." A client that follows it writes the U-labels with SMTPUTF8 and the
            // A-labels without - of the same domain.
            yield return new TestCaseData("xn--bcher-kva.test", "alice@bücher.test",        true)
                             .SetName("The local domain xn--bcher-kva.test, RCPT in U-labels with SMTPUTF8")
                             .SetProperty("Finding", "S-35");

            yield return new TestCaseData("bücher.test",        "alice@xn--bcher-kva.test", false)
                             .SetName("The local domain bücher.test, RCPT in A-labels without SMTPUTF8")
                             .SetProperty("Finding", "S-35");

            yield return new TestCaseData("xn--bcher-kva.test", "alice@xn--bcher-kva.test", false)
                             .SetName("The local domain xn--bcher-kva.test, RCPT in A-labels (a guard)")
                             .SetProperty("Finding", "S-35");

        }


        [TestCaseSource(nameof(LocalDomainForms))]
        [Description("RFC 5890 §2.3.2.1, RFC 6531 §3.7: a domain in U-labels and in A-labels is one domain - a recipient of a local domain in either form is local, delivered here, not refused as relaying")]
        public async Task A_recipient_of_a_local_domain_in_either_form_is_local(String LocalDomain, String Recipient, Boolean SmtpUtf8)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new() { LocalDomains = [ LocalDomain, "hermod.test" ] });
            await using var client = await server.ConnectAndEhloAsync("mx.client.example");

            var marker = Marker();
            var mail   = await client.CommandAsync("MAIL FROM:<news@client.example>" + (SmtpUtf8 ? " SMTPUTF8" : ""));
            var rcpt   = await client.CommandAsync($"RCPT TO:<{Recipient}>");

            Assert.That(rcpt.Code, Is.EqualTo(250), $"MAIL: {mail}" + Explain(client));

            var (_, final) = await client.DataAsync(Message("news@client.example", marker));
            var stored     = final?.Code == 250 ? await server.Storage.WaitForMarkerAsync(marker) : null;

            Assert.That(stored, Is.Not.Null, "stored here, as a local recipient's" + Explain(client));

        }

        #endregion

    }


    /// <summary>
    /// A server whose name is an internationalized domain name.
    /// </summary>
    [TestFixture]
    public sealed class InternationalizedHostnameTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { Hostname = "mx.bücher.test" };

        #region S-36: the server's name in the greeting and in the reply to EHLO

        [Test(Description = "RFC 6531 §3.7.1: \"If the SMTPUTF8-aware SMTP server provides domain names in the EHLO response, they MUST be in the form of LDH labels or A-labels\"; RFC 5321 §4.2 - the greeting's Domain, which the client reads before it knows of SMTPUTF8, is ASCII too")]
        [Property("Finding", "S-36")]
        public async Task The_server_names_itself_in_A_labels_in_its_greeting_and_its_reply_to_EHLO()
        {

            var (client, greeting) = await Server.ConnectMtaAsync();
            await using var _ = client;

            var (ehlo, _) = await client.EhloAsync("client.example");

            // The first word after the code: greeting = "220 " ( Domain / address-literal ) ...,
            // ehlo-ok-rsp = "250" SP Domain ... or "250-" Domain ... (RFC 5321 §4.2, §4.1.1.1).
            var greetingDomain = greeting.Text.Split(' ')[0];
            var ehloDomain     = ehlo.Text.Split(' ')[0];

            Assert.Multiple(() => {
                Assert.That(greetingDomain, Is.EqualTo("mx.xn--bcher-kva.test"), Explain(client));
                Assert.That(ehloDomain,     Is.EqualTo("mx.xn--bcher-kva.test"), Explain(client));
            });

        }

        #endregion


        #region S-47: the server's name in the Received field of an SMTPUTF8 transaction

        private async Task<(String? By, String Explanation)> ReceivedBy(String MailParameters)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            var mail  = await client.CommandAsync($"MAIL FROM:<sender@client.example>{MailParameters}");
            var rcpt  = await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            Assume.That(mail.Code, Is.EqualTo(250), Explain(client));
            Assume.That(rcpt.Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));
            Assume.That(final?.Code, Is.EqualTo(250), Explain(client));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            if (stored is null)
                return (null, Explain(client));

            // The topmost Received field - this server's - unfolded; its "by" clause.
            var end      = stored.Raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var received = Regex.Split(end >= 0 ? stored.Raw[..end] : stored.Raw, "\r\n(?![ \t])").
                               FirstOrDefault(field => field.StartsWith("Received:", StringComparison.OrdinalIgnoreCase));
            var by       = received is null ? null : Regex.Match(Regex.Replace(received, "\r\n[ \t]+", " "), @"\sby\s+(?<by>[^\s;]+)");

            return (by is { Success: true } ? by.Groups["by"].Value : null, Explain(client));

        }

        [Test(Description = "RFC 6531 §3.7.3: \"When an SMTPUTF8-aware SMTP server adds a trace field to a message that was or will be transmitted with the SMTPUTF8 parameter included in the MAIL commands, that server SHOULD use the U-label form for internationalized domain names in the new trace field\"")]
        [Property("Finding", "S-47")]
        public async Task In_an_SMTPUTF8_transaction_the_server_names_itself_in_U_labels_in_the_Received_field()
        {

            var (by, explanation) = await ReceivedBy(" SMTPUTF8");

            Assert.That(by, Is.EqualTo("mx.bücher.test"), explanation);

        }

        [Test(Description = "RFC 6531 §3.7.3: \"If the messages that include trace fields are sent ... without the SMTPUTF8 parameter included in the MAIL commands, trace field values must conform to RFC 5321\" - A-labels (S-36), a guard")]
        [Property("Finding", "S-47")]
        public async Task Without_SMTPUTF8_the_server_names_itself_in_A_labels_in_the_Received_field()
        {

            var (by, explanation) = await ReceivedBy("");

            Assert.That(by, Is.EqualTo("mx.xn--bcher-kva.test"), explanation);

        }

        #endregion

    }

}
