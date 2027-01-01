using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC) and RFC 8601 (Authentication-Results)
    /// on inbound mail: who the author is, which identity SPF checks, which signature DMARC
    /// passes on, and what the receiver writes down about it. The messages are signed by the
    /// suite's own DKIM signer, not by Hermod's.
    /// </summary>
    [TestFixture]
    public sealed partial class MessageAuthenticationTests : HermodServerTestBase
    {

        #region Setup

        /// <summary>
        /// Publish a domain's SPF and DMARC records in the test's DNS.
        /// </summary>
        private void Publish(String Domain, String? Spf = null, String? Dmarc = null)
        {

            if (Spf is not null)
                Server.Dns.Answer(Domain, DNSResourceRecordTypes.TXT,
                                  new TXT(DNSServiceName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), Spf));

            if (Dmarc is not null)
                Server.Dns.Answer("_dmarc." + Domain, DNSResourceRecordTypes.TXT,
                                  new TXT(DNSServiceName.Parse("_dmarc." + Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), Dmarc));

        }

        /// <summary>
        /// A DKIM key for the domain, its record published.
        /// </summary>
        private TestDkimKey KeyFor(String Domain, Boolean WithVersion = true)
        {
            var key = new TestDkimKey(Domain);
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record(WithVersion));
            return key;
        }

        /// <summary>
        /// A message from the given author header to alice, with a marker for its subject.
        /// </summary>
        private static String Message(String FromFields, String Marker)

            => FromFields +
               "To: <alice@hermod.test>\r\n" +
               $"Subject: {Marker}\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@client.example>\r\n" +
               "Date: Thu, 19 Nov 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello.\r\n";

        /// <summary>
        /// One transaction to alice: the reply to the end of data, the message as stored if it
        /// was, and the wire transcript.
        /// </summary>
        private async Task<(SmtpReply? Final, StoredMessage? Stored, String Explanation)> Deliver(String  Helo,
                                                                                                 String  MailFrom,
                                                                                                 String  Message,
                                                                                                 String  Marker)
        {

            await using var client = await Server.ConnectAndEhloAsync(Helo);

            var (mail, rcpts) = await client.EnvelopeAsync(MailFrom, "alice@hermod.test");
            Assert.That(mail.Code,      Is.EqualTo(250), Explain(client));
            Assert.That(rcpts[0].Code,  Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(Message);
            var stored     = final?.Code == 250 ? await Server.Storage.WaitForMarkerAsync(Marker) : null;

            return (final, stored, Explain(client));

        }

        /// <summary>
        /// The value of the topmost Authentication-Results field - this receiver's - unfolded.
        /// </summary>
        private static String AuthenticationResults(StoredMessage? Stored)
        {

            if (Stored is null)
                return "";

            var match = Regex.Match(Stored.Raw, @"^Authentication-Results:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline | RegexOptions.IgnoreCase);

            return match.Success
                       ? Regex.Replace(match.Groups["value"].Value.Replace("\r\n", ""), @"\s+", " ").Trim()
                       : "";

        }

        private static Boolean Says(String AuthenticationResults, String Result)
            => Regex.IsMatch(AuthenticationResults, $@"(^|[;\s]){Regex.Escape(Result)}([;\s]|$)", RegexOptions.IgnoreCase);

        #endregion


        [Test(Description = "RFC 7489 §4.2: a valid DKIM signature of the author's own domain is aligned, and DMARC passes - a guard for the suite's DKIM signer and the tests below")]
        public async Task An_authors_aligned_signature_passes_DMARC()
        {

            Publish("guard.author.test", Dmarc: "v=DMARC1; p=reject");
            using var key = KeyFor("guard.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.guard.author.test", "news@guard.author.test",
                                                             key.Sign(Message("From: <news@guard.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "dkim=pass"),  Is.True,          results);
                Assert.That(Says(results, "dmarc=pass"), Is.True,          results);
            });

        }


        [Test(Description = "RFC 6376 §3.6.1: the v= tag of a key record is \"RECOMMENDED, default is \"DKIM1\"\" - a key record without it is a key record")]
        [Property("Finding", "V-1")]
        public async Task A_key_record_without_a_version_tag_verifies()
        {

            Publish("noversion.author.test", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("noversion.author.test", WithVersion: false);

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.noversion.author.test", "news@noversion.author.test",
                                                             key.Sign(Message("From: <news@noversion.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "dkim=pass"),  Is.True,          results);
            });

        }


        [Test(Description = "RFC 8301 §3.1: \"rsa-sha1 MUST NOT be used for signing or verifying\" - signatures with it \"have permanently failed evaluation\"")]
        [Property("Finding", "V-3")]
        public async Task A_signature_with_rsa_sha1_does_not_pass()
        {

            Publish("sha1.author.test", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("sha1.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.sha1.author.test", "news@sha1.author.test",
                                                             key.Sign(Message("From: <news@sha1.author.test>\r\n", marker), "rsa-sha1", false), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                 Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "dkim=pass"),   Is.False,         results);
                Assert.That(Says(results, "dmarc=pass"),  Is.False,         results);
            });

        }


        [Test(Description = "RFC 6376 §3.2: the tags of a tag-list come in any order; §3.7 - the b= value is removed wherever b= stands. A signature with b= first verifies")]
        [Property("Finding", "V-4")]
        public async Task A_signature_whose_b_tag_comes_first_verifies()
        {

            Publish("bfirst.author.test", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("bfirst.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.bfirst.author.test", "news@bfirst.author.test",
                                                             key.Sign(Message("From: <news@bfirst.author.test>\r\n", marker), "rsa-sha256", true), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "dkim=pass"),  Is.True,          results);
            });

        }


        /// <summary>
        /// A message from the domain that fails DMARC: no SPF record, no signature.
        /// </summary>
        private async Task<(SmtpReply? Final, StoredMessage? Stored, String Explanation)> DeliverFailing(String Domain)
        {
            var marker = Marker();
            return await Deliver($"mx.{Domain}", $"news@{Domain}", Message($"From: <news@{Domain}>\r\n", marker), marker);
        }


        [Test(Description = "RFC 7489 §6.3: p=quarantine - a message that fails DMARC is taken and marked for quarantine (X-DMARC-Quarantine); a guard for how Hermod marks it")]
        public async Task A_message_failing_under_p_quarantine_is_quarantined()
        {

            Publish("quarantine.author.test", Dmarc: "v=DMARC1; p=quarantine");

            var (final, stored, explanation) = await DeliverFailing("quarantine.author.test");

            Assert.Multiple(() => {
                Assert.That(final?.Code,   Is.EqualTo(250),                          explanation);
                Assert.That(stored?.Raw,   Does.Contain("X-DMARC-Quarantine: true"), explanation);
            });

        }


        [Test(Description = "RFC 9989 §4.7, t: \"if the policy is \"reject\" and the value of the \"t\" tag is \"y\", a policy of \"quarantine\" will be applied to failing messages\" - taken and marked, not refused. Until RFC 9989 this was pct=0 (R-7)")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-48")]
        public async Task Under_p_reject_with_t_y_a_failing_message_is_quarantined()
        {

            Publish("testing.author.test", Dmarc: "v=DMARC1; p=reject; t=y");

            var (final, stored, explanation) = await DeliverFailing("testing.author.test");

            Assert.Multiple(() => {
                Assert.That(final?.Code,   Is.EqualTo(250),                          explanation);
                Assert.That(stored?.Raw,   Does.Contain("X-DMARC-Quarantine: true"), "not quarantined, as if p=none " + explanation);
            });

        }


        [Test(Description = "RFC 5322 §3.6: one From: field, no more; RFC 7489 §6.6.1 - a second one must not let DMARC pass on the one while a reader is shown the other")]
        public async Task Two_From_fields_do_not_pass_DMARC_on_either()
        {

            Publish("victim.test",   Dmarc: "v=DMARC1; p=reject");
            Publish("attacker.test", Spf:   "v=spf1 ip4:127.0.0.1 -all", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("attacker.test");

            // A reader shows the first; h=from signs the last (RFC 6376 §5.4.2), the attacker's own.
            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.attacker.test", "me@attacker.test",
                                                             key.Sign(Message("From: <ceo@victim.test>\r\nFrom: <me@attacker.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || !Says(results, "dmarc=pass"), Is.True,
                        $"delivered as dmarc=pass: {results}{explanation}");

        }


        [Test(Description = "RFC 5322 §3.6.2: more than one address in From: needs a Sender:; RFC 7489 §6.6.1 - DMARC must not pass on one of them while a reader is shown another")]
        public async Task A_From_field_with_two_addresses_does_not_pass_DMARC_on_one_of_them()
        {

            Publish("victim2.test",   Dmarc: "v=DMARC1; p=reject");
            Publish("attacker2.test", Spf:   "v=spf1 ip4:127.0.0.1 -all", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("attacker2.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.attacker2.test", "me@attacker2.test",
                                                             key.Sign(Message("From: <ceo@victim2.test>, <me@attacker2.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || !Says(results, "dmarc=pass"), Is.True,
                        $"delivered as dmarc=pass: {results}{explanation}");

        }


        #region V-41

        [Test(Description = "RFC 5322 §3.4.1: local-part = dot-atom / quoted-string / obs-local-part, and §3.2.4: qtext = %d33 / %d35-91 / %d93-126 - \"<\" and \">\" among it; RFC 7489 §6.6.1: \"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC\" - an author at a domain with p=reject, unauthenticated, is not delivered because a \"<\" in the quoted local-part hid the address")]
        [Property("Finding", "V-41")]
        public async Task An_author_with_an_angle_bracket_in_a_quoted_local_part_is_checked_by_DMARC()
        {

            Publish("victim3.test",   Dmarc: "v=DMARC1; p=reject");
            Publish("attacker3.test", Spf:   "v=spf1 ip4:127.0.0.1 -all");

            // A reader shows "ceo<x"@victim3.test; nothing of victim3.test authenticated it.
            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.attacker3.test", "me@attacker3.test",
                                                             Message("From: \"ceo<x\"@victim3.test\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || Says(results, "dmarc=fail"), Is.True,
                        $"delivered without DMARC failing: {results}{explanation}");

        }


        [Test(Description = "RFC 5322 §3.2.4, §3.4.1; RFC 7489 §6.6.1: \"The case of a syntactically valid multi-valued RFC5322.From field presents a particular challenge. The process in this case is to apply the DMARC check using each of those domains\" - an author whose quoted local-part holds a \">\" is one of two, and DMARC must not pass on the other while a reader is shown both")]
        [Property("Finding", "V-41")]
        public async Task A_second_author_does_not_pass_DMARC_beside_one_with_an_angle_bracket_in_its_local_part()
        {

            Publish("victim4.test",   Dmarc: "v=DMARC1; p=reject");
            Publish("attacker4.test", Spf:   "v=spf1 ip4:127.0.0.1 -all", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("attacker4.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.attacker4.test", "me@attacker4.test",
                                                             key.Sign(Message("From: \"ceo<x\"@victim4.test, <me@attacker4.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || !Says(results, "dmarc=pass"), Is.True,
                        $"delivered as dmarc=pass: {results}{explanation}");

        }


        [Test(Description = "RFC 5322 §3.4: a display-name that is a quoted-string with \"<\", \">\" and \",\" in it - the angle-addr after it is the author, checked by DMARC")]
        public async Task An_author_behind_a_quoted_display_name_with_angle_brackets_is_checked_by_DMARC()
        {

            Publish("victim5.test",   Dmarc: "v=DMARC1; p=reject");
            Publish("attacker5.test", Spf:   "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.attacker5.test", "me@attacker5.test",
                                                        Message("From: \"The CEO, <ceo@board.test>\" <ceo@victim5.test>\r\n", marker), marker);

            // Refused, or - p=reject alone refuses nothing (RFC 9989 §7.4, V-50) - taken and marked.
            Assert.That(final?.Code == 550 || stored?.Raw.Contains("X-DMARC-Quarantine: true") == true, Is.True, explanation);

        }

        #endregion


        [Test(Description = "RFC 7489 §4.2, §10.1: forwarded mail fails SPF for the forwarder's envelope, but the author's aligned DKIM signature satisfies DMARC - an early SPF rejection must not pre-empt it")]
        public async Task Forwarded_mail_with_the_authors_signature_passes_DMARC_despite_an_SPF_fail()
        {

            Publish("forwarder.test", Spf:   "v=spf1 -all");
            Publish("fwd.author.test", Dmarc: "v=DMARC1; p=reject");
            using var key = KeyFor("fwd.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.forwarder.test", "list@forwarder.test",
                                                             key.Sign(Message("From: <news@fwd.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                 Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "spf=fail"),    Is.True,          "the SPF result is still written down: " + results);
                Assert.That(Says(results, "dmarc=pass"),  Is.True,          results);
            });

        }


        [Test(Description = "RFC 7208 §8.4: an SPF fail with nothing else to vouch for the author is not delivered as authenticated - a guard for the test above")]
        public async Task An_SPF_fail_with_only_a_foreign_signature_is_not_delivered_as_authenticated()
        {

            Publish("forwarder2.test", Spf:   "v=spf1 -all");
            Publish("own.author.test", Dmarc: "v=DMARC1; p=none");
            using var key = KeyFor("someone-else.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.forwarder2.test", "list@forwarder2.test",
                                                             key.Sign(Message("From: <news@own.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || Says(results, "spf=fail") && !Says(results, "dmarc=pass"), Is.True,
                        $"{results}{explanation}");

        }


        [Test(Description = "RFC 6376 §4.2: \"a Verifier SHOULD evaluate signatures independently and on their own merits\"; RFC 7489 §4.2 - DMARC passes on the author's signature, also behind a mail service's")]
        public async Task DMARC_passes_on_the_authors_signature_behind_a_mail_services()
        {

            Publish("esp.test",          Spf:   "v=spf1 ip4:127.0.0.1 -all");
            Publish("brand.author.test", Dmarc: "v=DMARC1; p=reject");
            using var brand   = KeyFor("brand.author.test");
            using var service = KeyFor("esp.test");

            // The author signs first, the mail service on top.
            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.esp.test", "bounces@esp.test",
                                                             service.Sign(brand.Sign(Message("From: <news@brand.author.test>\r\n", marker))), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                 Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "dmarc=pass"),  Is.True,          results);
            });

        }


        [Test(Description = "RFC 7489 §6.6.1, §3.1: DMARC is about the From: domain - a null reverse-path does not exempt a message from it, or a bounce could carry any author")]
        public async Task A_null_sender_does_not_exempt_a_message_from_DMARC()
        {

            Publish("bouncer.test",        Spf:   "v=spf1 ip4:127.0.0.1 -all");
            Publish("strict.author.test",  Dmarc: "v=DMARC1; p=reject");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("bouncer.test", "",
                                                             Message("From: <ceo@strict.author.test>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || Says(results, "dmarc=fail"), Is.True,
                        $"neither refused nor marked dmarc=fail: {results}{explanation}");

        }


        [Test(Description = "RFC 7208 §2.4: with a null reverse-path SPF checks postmaster@ the HELO identity; RFC 8601 §2.7.2 - the result names that identity, as smtp.helo or smtp.mailfrom")]
        [Property("Finding", "V-2")]
        public async Task The_SPF_result_of_a_null_sender_names_the_HELO_identity()
        {

            Publish("helo-only.test", Spf: "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("helo-only.test", "",
                                                             Message("From: <mailer-daemon@helo-only.test>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,               Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "spf=pass"),  Is.True,          results);
                Assert.That(Says(results, "smtp.helo=helo-only.test") || Says(results, "smtp.mailfrom=postmaster@helo-only.test"), Is.True,
                            "the identity SPF checked: " + results);
            });

        }


        #region V-39, V-40: the HELO identity (RFC 7208 §2.3, §4.3)

        [Test(Description = "RFC 7208 §2.3: \"It is RECOMMENDED that SPF verifiers not only check the \"MAIL FROM\" identity but also separately check the \"HELO\" identity by applying the check_host() function\"; §8.4: on \"fail\" the server \"MAY reject\"; RFC 8601 §2.7.2: the result names \"either \"mailfrom\" or \"helo\"\" - a HELO name whose SPF record authorizes nobody is either refused or recorded as spf=fail smtp.helo=, even where the reverse-path passes")]
        [Property("Finding", "V-40")]
        public async Task The_HELO_identity_is_checked_as_well()
        {

            Publish("forged-helo.test", Spf: "v=spf1 -all");
            Publish("honest.test",      Spf: "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("forged-helo.test", "news@honest.test",
                                                             Message("From: <news@honest.test>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.That(final?.Class == 5 || Says(results, "spf=fail") && Says(results, "smtp.helo=forged-helo.test"), Is.True,
                        $"the HELO identity's fail is neither refused nor recorded: {results}{explanation}");

        }


        [Test(Description = "RFC 7208 §2.3: \"This SPF check can only be performed when the \"HELO\" string is a valid, multi-label domain name\" - an address literal as HELO leaves the reverse-path's result alone - a guard for V-40")]
        [Property("Finding", "V-40")]
        public async Task An_address_literal_as_HELO_leaves_the_reverse_paths_result_alone()
        {

            Publish("literal-helo.test", Spf: "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("[127.0.0.1]", "news@literal-helo.test",
                                                             Message("From: <news@literal-helo.test>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "spf=pass"),   Is.True,          results);
                Assert.That(Says(results, "spf=fail"),   Is.False,         results);
            });

        }


        [Test(Description = "RFC 7208 §4.3: a <domain> that \"is not a multi-label domain name\" is \"none\" at once, without a lookup - a reverse-path of a single label is not refused for the record a single label happens to have, or a resolver finds for it through its search list")]
        [Property("Finding", "V-39")]
        public async Task A_sender_of_a_single_label_domain_is_not_judged_by_SPF()
        {

            Publish("workstation", Spf: "v=spf1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "news@workstation",
                                                             Message("From: <news@client.example>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,               Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "spf=fail"),  Is.False,         results);
            });

        }


        [Test(Description = "RFC 7208 §2.4: with a null reverse-path the identity is postmaster@ the HELO name; §4.3: a <domain> that \"is not a multi-label domain name\" is \"none\" at once - a bounce from a host that greets with a single label is not refused for the record a single label happens to have - a guard for V-39")]
        [Property("Finding", "V-39")]
        public async Task A_bounce_from_a_single_label_HELO_is_not_judged_by_SPF()
        {

            Publish("workstation", Spf: "v=spf1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("workstation", "",
                                                             Message("From: <mailer-daemon@client.example>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,               Is.EqualTo(250),  explanation);
                Assert.That(Says(results, "spf=fail"),  Is.False,         results);
            });

        }

        #endregion


        #region S-43, S-44: Authentication-Results fields the message brought along (RFC 8601 §5)

        /// <summary>
        /// Every Authentication-Results field of the stored message, unfolded, top down.
        /// </summary>
        private static IReadOnlyList<String> AllAuthenticationResults(StoredMessage? Stored)

            => Stored is null
                   ? []
                   : [ .. Regex.Matches(Stored.Raw[..Math.Max(0, Stored.Raw.IndexOf("\r\n\r\n", StringComparison.Ordinal))],
                                        @"^Authentication-Results:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline | RegexOptions.IgnoreCase).
                           Select(match => Regex.Replace(match.Groups["value"].Value.Replace("\r\n", ""), @"\s+", " ").Trim()) ];

        /// <summary>
        /// The authserv-id of an Authentication-Results value, and its version, if any (RFC 8601 §2.2:
        /// authres-header-field = "Authentication-Results:" [CFWS] authserv-id [ CFWS authres-version ] ...).
        /// </summary>
        private static (String Id, String? Version) AuthServId(String Value)
        {
            var match = Regex.Match(Value, @"^(?<id>[^\s;()]+)(?:\s*\([^)]*\))?(?:\s+(?<version>\d+))?\s*(;|$)");
            return (match.Groups["id"].Value, match.Groups["version"].Success ? match.Groups["version"].Value : null);
        }

        public static IEnumerable<TestCaseData> ForgedAuthServIds()
        {

            TestCaseData Case(String Name, String Field)
                => new TestCaseData(Field).SetName($"A forged Authentication-Results field of this server is removed: {Name}")
                                          .SetProperty("Finding", "S-43");

            yield return Case("its own authserv-id",                  "Authentication-Results: mx.hermod.test; spf=pass smtp.mailfrom=bank.example; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example\r\n");
            yield return Case("its authserv-id in other case",        "Authentication-Results: MX.Hermod.TEST; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example\r\n");
            yield return Case("its authserv-id, with version 1",      "Authentication-Results: mx.hermod.test 1; dmarc=pass header.from=bank.example\r\n");

        }

        [TestCaseSource(nameof(ForgedAuthServIds))]
        [Description("RFC 8601 §5: \"any MTA conforming to this specification MUST delete any discovered instance of this header field that claims, by virtue of its authentication service identifier, to have been added within its trust boundary but that did not come directly from another trusted MTA. For example, an MTA for example.com receiving a message MUST delete or otherwise obscure any instance of this header field bearing an authentication service identifier indicating that the header field was added within example.com prior to adding its own header fields\" - or a sender writes \"dmarc=pass\" for the reader's filters itself")]
        public async Task A_forged_Authentication_Results_field_of_this_server_is_removed(String Forged)
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "sender@client.example",
                                                             Forged + Message("From: <ceo@bank.example>\r\n", marker), marker);

            var fields = AllAuthenticationResults(stored);
            var ours   = fields.Where(field => AuthServId(field).Id.Equals("mx.hermod.test", StringComparison.OrdinalIgnoreCase)).ToList();

            Assert.Multiple(() => {
                Assert.That(final?.Code, Is.EqualTo(250),                  explanation);
                Assert.That(ours,        Has.Count.EqualTo(1),             "one Authentication-Results field of mx.hermod.test - its own: " + String.Join(" | ", fields));
                Assert.That(fields.FirstOrDefault(), Is.EqualTo(ours.FirstOrDefault()), "its own is the topmost");
                // The server's own field names the From: domain too ("dmarc=none header.from=bank.example");
                // what it cannot say is what only the forged one said.
                Assert.That(String.Join(" | ", ours), Does.Not.Contain("dmarc=pass").And.Not.Contain("header.d=bank.example"), "nothing of the forged one");
            });

        }


        [Test(Description = "RFC 8601 §5: \"An MTA SHOULD remove any instance of this header field bearing a version (express or implied) that it does not support. However, an MTA MUST remove such a header field if the SMTP connection [SMTP] relaying the message is not from a trusted internal MTA\" - version 1 is the only one there is")]
        [Property("Finding", "S-44")]
        public async Task An_Authentication_Results_field_of_a_version_not_supported_is_removed()
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "sender@client.example",
                                                             "Authentication-Results: mx.elsewhere.example 2; dmarc=pass header.from=bank.example\r\n" +
                                                             Message("From: <ceo@bank.example>\r\n", marker), marker);

            var fields = AllAuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code, Is.EqualTo(250), explanation);
                Assert.That(fields.Where(field => AuthServId(field).Version is { } version && version != "1"), Is.Empty,
                            "no field of version 2: " + String.Join(" | ", fields));
            });

        }

        #endregion

        #region S-45: what SPF authenticated, and what it did not (RFC 8601 §2.7.2)

        [Test(Description = "RFC 8601 §2.7.2: \"If the retrieved sender policies used to evaluate SPF do not contain explicit provisions for authenticating the local-part ... of an address, the \"pvalue\" reported along with results for this mechanism SHOULD NOT include the local-part or the following \"@\" character\"; §4: \"an MTA adding this header field SHOULD NOT include any data that have not been authenticated by the method(s) being applied\" - an SPF pass for client.example says nothing of alice")]
        [Property("Finding", "S-45")]
        public async Task The_SPF_result_names_the_domain_SPF_authenticated_not_the_local_part()
        {

            Publish("spf-domain.test", Spf: "v=spf1 ip4:127.0.0.1 -all");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "alice@spf-domain.test",
                                                             Message("From: <alice@spf-domain.test>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                                         Is.EqualTo(250), explanation);
                Assert.That(Says(results, "spf=pass"),                            Is.True,         results);
                Assert.That(Says(results, "smtp.mailfrom=spf-domain.test"),       Is.True,         "the domain SPF authenticated: " + results);
                Assert.That(results,                                              Does.Not.Contain("alice@"), results);
            });

        }

        #endregion


        #region S-91: the mark of a quarantined message is not continued by the message

        [Test(Description = "RFC 7489 §6.3: p=quarantine - \"The Domain Owner wishes to have email that fails the DMARC mechanism check be treated by Mail Receivers as suspicious\"; RFC 5322 §2.2.3: a line that begins with white space continues the field above it - a message whose first line does is refused, or the mark the server puts above it, X-DMARC-Quarantine, says \"true\" and nothing of the message's")]
        [Property("Finding", "S-91")]
        public async Task The_mark_of_a_quarantined_message_is_not_continued_by_the_message()
        {

            Publish("folded.author.test", Dmarc: "v=DMARC1; p=quarantine");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.folded.author.test", "news@folded.author.test",
                                                             " is what it is not\r\n" + Message("From: <news@folded.author.test>\r\n", marker), marker);

            if (final?.Class == 5)
                return;     // refused: nothing to mark

            Assert.That(stored, Is.Not.Null, explanation);

            // A message without a From in its header has no author DMARC could fail: no mark then.
            var mark = Regex.Match(stored!.Raw, @"^X-DMARC-Quarantine:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline | RegexOptions.IgnoreCase);

            if (mark.Success)
                Assert.That(Regex.Replace(mark.Groups["value"].Value, @"\s+", " ").Trim(), Is.EqualTo("true"), explanation + stored.Raw);

        }

        #endregion


        #region S-92: a message that begins with an empty line has no author and no signature

        [Test(Description = "RFC 5322 §2.1: the body \"is separated from the header section by an empty line\"; RFC 8601 §2.7.1: dkim=none - \"The message was not signed\"; RFC 7489 §6.6.1: \"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC\" - a signed message with an empty line put in front has its signature and its From in the body: it is refused, or neither DKIM nor DMARC passes on them")]
        [Property("Finding", "S-92")]
        public async Task A_signature_below_an_empty_first_line_signs_nothing()
        {

            Publish("emptyline.author.test", Dmarc: "v=DMARC1; p=reject");
            using var key = KeyFor("emptyline.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "sender@client.example",
                                                             "\r\n" + key.Sign(Message("From: <news@emptyline.author.test>\r\n", marker)), marker);

            if (final?.Class == 5)
                return;     // refused: no result to read

            Assert.That(stored, Is.Not.Null, explanation);

            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(results,                     Is.Not.Empty,                                         explanation);
                Assert.That(Says(results, "dkim=pass"),  Is.False,                                             "the signature is in the body: " + results);
                Assert.That(Says(results, "dmarc=pass"), Is.False,                                             "the From is in the body: "      + results);
                Assert.That(results,                     Does.Not.Contain("header.from=emptyline.author.test"), "the header section has no From");
            });

        }


        [Test(Description = "RFC 7489 §6.6.1: \"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC\"; RFC 5322 §2.1: the body \"is separated from the header section by an empty line\" - a message that begins with one has no From: it is refused, or DMARC passes on no line of its body, though SPF passes for the domain that line names")]
        [Property("Finding", "S-92")]
        public async Task DMARC_finds_no_author_below_an_empty_first_line()
        {

            Publish("emptyspf.author.test", Spf: "v=spf1 ip4:127.0.0.1 -all", Dmarc: "v=DMARC1; p=reject");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.emptyspf.author.test", "news@emptyspf.author.test",
                                                             "\r\n" + Message("From: <news@emptyspf.author.test>\r\n", marker), marker);

            if (final?.Class == 5)
                return;     // refused: no result to read

            Assert.That(stored, Is.Not.Null, explanation);

            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(Says(results, "spf=pass"),   Is.True,                                             "SPF is about the envelope: " + results);
                Assert.That(Says(results, "dmarc=pass"), Is.False,                                            "the From is in the body: "   + results);
                Assert.That(results,                     Does.Not.Contain("header.from=emptyspf.author.test"), "the header section has no From");
            });

        }


        [Test(Description = "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section or message body\" - a message from another server that begins with an empty line is delivered as it came, below the server's own fields (a guard for S-92)")]
        [Property("Finding", "S-92")]
        public async Task A_message_that_begins_with_an_empty_line_is_delivered_as_it_came()
        {

            var marker  = Marker();
            var message = "\r\n" + Message("From: <sender@client.example>\r\n", marker);
            var (final, stored, explanation) = await Deliver("client.example", "sender@client.example", message, marker);

            Assert.That(final?.Code,  Is.EqualTo(250),                          explanation);
            Assert.That(stored?.Raw,  Does.EndWith("\r\n" + message),           explanation);
            Assert.That(stored!.Raw.IndexOf("\r\n\r\n", StringComparison.Ordinal), Is.EqualTo(stored.Raw.Length - message.Length - 2),
                        "the first empty line is the message's own");

        }

        #endregion

    }

}
