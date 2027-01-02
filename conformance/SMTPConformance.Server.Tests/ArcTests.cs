using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 8617 (ARC) as Hermod's server validates it on inbound mail, and as it reports the
    /// result in Authentication-Results (§7). The chains are sealed by the suite's own ARC
    /// sealer (<see cref="TestArc"/>), not by Hermod's.
    /// </summary>
    [TestFixture]
    public sealed partial class ArcValidationTests : HermodServerTestBase
    {

        #region Setup

        private TestDkimKey forwarder = null!;

        [OneTimeSetUp]
        public void PublishTheForwardersKey()
        {
            forwarder = new TestDkimKey("forwarder.example", "arc");
            Server.Dns.Answer(forwarder.RecordName, DNSResourceRecordTypes.TXT, forwarder.Record());
        }

        [OneTimeTearDown]
        public void DisposeTheKey()
            => forwarder?.Dispose();


        private static String Message(String Marker)

            => "From: <news@origin.example>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               $"Subject: {Marker}\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@origin.example>\r\n" +
               "Date: Thu, 19 Nov 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello through a list.\r\n";

        private String Sealed(String Message, params TestArcSealOptions[] Sets)
        {
            foreach (var set in Sets.Length == 0 ? [ new TestArcSealOptions() ] : Sets)
                Message = TestArc.Seal(Message, forwarder, set);
            return Message;
        }

        /// <summary>
        /// One transaction from the forwarder to alice: the final reply (null if none came in
        /// time), the arc= result of the stored message ("" if none), and what to print.
        /// </summary>
        private async Task<(SmtpReply? Final, String Arc, String Explanation)> Deliver(String Message, String Marker, Boolean Utf8 = false)
        {

            await using var client = await Server.ConnectAndEhloAsync("mx.forwarder.example");

            var (mail, rcpts) = Utf8
                                    ? (await client.CommandAsync("MAIL FROM:<list@forwarder.example> SMTPUTF8"),
                                       new[] { await client.CommandAsync("RCPT TO:<alice@hermod.test>") })
                                    : await client.EnvelopeAsync("list@forwarder.example", "alice@hermod.test");
            Assert.That(mail.Code,      Is.EqualTo(250), Explain(client));
            Assert.That(rcpts[0].Code,  Is.EqualTo(250), Explain(client));

            SmtpReply? final = null;

            try
            {
                (_, final) = await client.DataAsync(Message);
            }
            catch (TimeoutException)
            {
                // asserted by the caller
            }

            var stored  = final?.Code == 250 ? await Server.Storage.WaitForMarkerAsync(Marker) : null;
            var results = stored is null
                              ? ""
                              : Regex.Match(stored.Raw, @"^Authentication-Results:(?<value>[^\r\n]*(?:\r\n[ \t][^\r\n]*)*)", RegexOptions.Multiline | RegexOptions.IgnoreCase).Groups["value"].Value;
            var arc     = Regex.Match(results, @"(?:^|[;\s])arc=(?<result>[a-z]+)", RegexOptions.IgnoreCase).Groups["result"].Value.ToLowerInvariant();

            return (final, arc, $"Authentication-Results:{results}\n{Explain(client)}");

        }

        /// <param name="Utf8">MAIL FROM with SMTPUTF8 - for a message whose header fields hold UTF-8.</param>
        private async Task AssertArc(String Message, String Marker, String Expected, Boolean Utf8 = false)
        {

            var (final, arc, explanation) = await Deliver(Message, Marker, Utf8);

            Assert.Multiple(() => {
                Assert.That(final?.Code, Is.EqualTo(250),      explanation);
                Assert.That(arc,         Is.EqualTo(Expected), explanation);
            });

        }

        #endregion


        #region The chain as it should be

        [Test(Description = "RFC 8617 §5.2: one ARC set with a valid AMS and AS, cv=none - the chain passes; a guard for the suite's sealer")]
        public async Task One_ARC_set_passes()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker)), marker, "pass");
        }

        [Test(Description = "RFC 8617 §5.2: two sets, the second with cv=pass - the chain passes")]
        public async Task Two_ARC_sets_pass()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new(), new()), marker, "pass");
        }

        [Test(Description = "RFC 8617 §5.2 step 4: the body changed after the newest AMS - the chain fails")]
        public async Task A_body_changed_after_sealing_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker)).Replace("Hello through a list.", "Hello from somebody else."), marker, "fail");
        }

        [Test(Description = "RFC 8617 §5.2 step 3B: \"The instance values of the ARC Sets MUST form a continuous sequence from 1..N with no gaps or repetition\" - sets 1 and 3")]
        public async Task A_gap_in_the_instances_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new(), new TestArcSealOptions { Instance = 3 }), marker, "fail");
        }

        [Test(Description = "RFC 8617 §5.2 step 3A: \"Each ARC Set MUST contain exactly one each of the three ARC header fields\" - instance 1 twice")]
        public async Task An_instance_twice_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new(), new TestArcSealOptions { Instance = 1 }), marker, "fail");
        }

        [Test(Description = "RFC 8617 §5.2 step 3C: \"For the ARC Set with instance value = 1, the value MUST be \"none\"\"")]
        public async Task A_first_set_saying_cv_pass_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { Cv = "pass" }), marker, "fail");
        }

        [Test(Description = "RFC 8617 §5.2 step 2: the newest set saying cv=fail - the chain fails")]
        public async Task A_newest_set_saying_cv_fail_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new(), new TestArcSealOptions { Cv = "fail" }), marker, "fail");
        }

        #endregion

        #region What a validator has to refuse

        [Test(Description = "RFC 8617 §5.2 step 1: \"The maximum number of ARC Sets that can be attached to a message is 50. If more than the maximum exist, the Chain Validation Status is \"fail\"\"")]
        [Property("Finding", "A-1")]
        public async Task More_than_50_ARC_sets_fail()
        {

            var marker  = Marker();
            var message = Message(marker);

            for (var i = 1; i <= 51; i++)
                message = TestArc.Seal(message, forwarder);

            await AssertArc(message, marker, "fail");

        }

        [Test(Description = "RFC 8617 §4.1.3: \"the DKIM \"h\" tag is NOT allowed and, if found, MUST result in a cv status of \"fail\"\"")]
        [Property("Finding", "A-2")]
        public async Task An_ARC_Seal_with_an_h_tag_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { ExtraSealTags = "h=from:to" }), marker, "fail");
        }

        [Test(Description = "RFC 6376 §3.2, which ARC's tag-lists follow: \"Tags with duplicate names MUST NOT occur within a single tag-list; if a tag name does occur more than once, the entire tag-list is invalid\" - cv=fail, then cv=pass")]
        [Property("Finding", "A-3")]
        public async Task An_ARC_Seal_naming_cv_twice_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new(), new TestArcSealOptions { Cv = "fail; cv=pass" }), marker, "fail");
        }

        [Test(Description = "RFC 8617 §5.2 imports the signature methods of RFC 6376, and RFC 8301 §3.1: \"rsa-sha1 MUST NOT be used for signing or verifying\"")]
        [Property("Finding", "V-3")]
        public async Task A_chain_sealed_with_rsa_sha1_fails()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { Algorithm = "rsa-sha1" }), marker, "fail");
        }

        [Test(Description = "RFC 6376 §3.2: the tags of a tag-list may come in any order; §3.7: the b= value is removed wherever b= stands - b= first in the AMS and the AS")]
        [Property("Finding", "V-4")]
        public async Task A_chain_whose_signatures_come_first_passes()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { SignatureFirst = true }), marker, "pass");
        }

        #endregion

        #region A-6: the ARC-Message-Signature read as a DKIM-Signature

        private static String WithWhiteSpace(String Marker)
            => Message(Marker).Replace("Hello through a list.\r\n", "Hello  through a list.  \r\nBye.\r\n");

        [Test(Description = "RFC 8617 §4.1.2: the AMS \"is syntactically and semantically identical to a DKIM-Signature header field\"; RFC 6376 §3.5, c=: \"If no canonicalization algorithm is specified, the Signer MUST use \"simple/simple\"\" - an AMS without c=, made simple/simple, passes")]
        [Property("Finding", "A-6")]
        public async Task An_AMS_without_c_is_simple_simple()
        {
            var marker = Marker();
            await AssertArc(Sealed(WithWhiteSpace(marker), new TestArcSealOptions { AmsCanonicalization = null }), marker, "pass");
        }

        [Test(Description = "RFC 8617 §4.1.2; RFC 6376 §3.5, c=: \"If only one algorithm is named, that algorithm is used for the header and \"simple\" is used for the body. For example, \"c=relaxed\" is treated the same as \"c=relaxed/simple\"\" - an AMS with c=relaxed over a body with white space that simple canonicalization keeps passes")]
        [Property("Finding", "A-6")]
        public async Task An_AMS_with_c_relaxed_hashes_the_body_simple()
        {
            var marker = Marker();
            await AssertArc(Sealed(WithWhiteSpace(marker), new TestArcSealOptions { AmsCanonicalization = "relaxed" }), marker, "pass");
        }

        [Test(Description = "RFC 8617 §5.2 step 4; RFC 6376 §3.4.3, §3.5: with c=relaxed the body of the AMS is canonicalized simple, so white space put into it after sealing makes the chain fail, where relaxed body canonicalization would have hidden it")]
        [Property("Finding", "A-6")]
        public async Task White_space_added_to_a_body_sealed_with_c_relaxed_fails()
        {
            var marker = Marker();
            var sealed_ = Sealed(Message(marker), new TestArcSealOptions { AmsCanonicalization = "relaxed" });
            await AssertArc(sealed_.Replace("Hello through a list.\r\n", "Hello   through a list.  \r\n"), marker, "fail");
        }

        [Test(Description = "RFC 8617 §4.1.2; RFC 6376 §3.5, bh=: \"Whitespace is ignored in this value and MUST be ignored when reassembling the original signature\" - an AMS whose bh= is folded passes")]
        [Property("Finding", "A-6")]
        public async Task An_AMS_with_bh_folded_passes()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { AmsTags = tags => Regex.Replace(tags, @"bh=(.{20})(.+)$", "bh=$1\r\n\t$2") }), marker, "pass");
        }

        [TestCase("relaxed/simple")]
        [TestCase("simple/simple")]
        [Description("RFC 8617 §4.1.2; RFC 6376 §3.5, c=: both canonicalizations named - an AMS with c=relaxed/simple or c=simple/simple over a body with white space passes (a guard for A-6)")]
        [Property("Finding", "A-6")]
        public async Task An_AMS_with_both_canonicalizations_named_passes(String Canonicalization)
        {
            var marker = Marker();
            await AssertArc(Sealed(WithWhiteSpace(marker), new TestArcSealOptions { AmsCanonicalization = Canonicalization }), marker, "pass");
        }

        #endregion

        #region A-13: a last line of a control character is a line

        private static String WithLastLine(String Marker, String Lines)
            => Message(Marker).Replace("Hello through a list.\r\n", "Hello through a list.\r\n" + Lines);

        private static IEnumerable<TestCaseData> LastLinesOfAControlCharacter()
        {

            static TestCaseData Case(String What, String Canonicalization, String Lines)
                => new TestCaseData(Canonicalization, Lines).SetName($"An AMS with c={Canonicalization} over a body whose last line is {What} passes")
                                                            .SetProperty("Finding", "A-13");

            yield return Case("a DOS end-of-file, 1A",                  "relaxed/simple", "\x1A\r\n");
            yield return Case("a DEL, 7F",                              "relaxed/simple", "\x7F\r\n");
            yield return Case("a DOS end-of-file and two empty lines",  "relaxed/simple", "\x1A\r\n\r\n\r\n");
            yield return Case("a DOS end-of-file, 1A",                  "simple/simple",  "\x1A\r\n");

        }

        [TestCaseSource(nameof(LastLinesOfAControlCharacter))]
        [Description("RFC 8617 §4.1.2: \"The AMS header field has the same syntax and semantics as the DKIM-Signature field\"; RFC 6376 §3.4.3: \"The \"simple\" body canonicalization algorithm ignores all empty lines at the end of the message body. An empty line is a line of zero length after removal of the line terminator\"; RFC 5322 §3.5: text = %d1-9 / %d11 / %d12 / %d14-127 - an AMS that hashes the body simple over a last line of a control character passes")]
        public async Task An_AMS_hashing_the_body_simple_over_a_last_line_of_a_control_character_passes(String Canonicalization, String Lines)
        {
            var marker = Marker();
            await AssertArc(Sealed(WithLastLine(marker, Lines), new TestArcSealOptions { AmsCanonicalization = Canonicalization }), marker, "pass");
        }

        [Test(Description = "RFC 8617 §5.2 step 4; RFC 6376 §3.4.3: \"converts \"*CRLF\" at the end of the body to a single \"CRLF\"\" - a line of a control character added to the end of a body sealed simple makes the chain fail; it is no empty line (a guard for A-13)")]
        [Property("Finding", "A-13")]
        public async Task A_line_of_a_control_character_added_to_a_body_sealed_simple_fails()
        {
            var marker  = Marker();
            var sealed_ = Sealed(Message(marker), new TestArcSealOptions { AmsCanonicalization = "relaxed/simple" });
            await AssertArc(sealed_ + "\x1A\r\n", marker, "fail");
        }

        #endregion

        #region A-8: the key of an ARC signature

        /// <summary>
        /// A key of its own for the forwarder of one test - under a domain of its own, its key
        /// record published as given - and the message sealed with it.
        /// </summary>
        private String SealedWithAKeyOfItsOwn(String Message, String Label, String TagsBeforeKey = "v=DKIM1; k=rsa; ", Int32 Bits = 2048, TestArcSealOptions? Options = null)
        {

            using var key = new TestDkimKey($"{Label}.forwarder.example", "arc", Bits);

            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record(TagsBeforeKey));

            return TestArc.Seal(Message, key, Options);

        }


        [Test(Description = "RFC 8617 §5.2: \"Canonicalization, hash functions, and signature validation methods are imported from [RFC6376]\", which RFC 8301 updates - §3.2: \"Verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid signatures\" - an ARC set sealed with a key of 512 bits")]
        [Property("Finding", "A-8")]
        public async Task An_ARC_set_sealed_with_a_key_of_512_bits_fails()
        {
            var marker = Marker();
            await AssertArc(SealedWithAKeyOfItsOwn(Message(marker), "bits512", Bits: 512), marker, "fail");
        }

        [Test(Description = "RFC 8301 §3.2: \"Verifiers MUST be able to validate signatures with keys ranging from 1024 bits to 4096 bits\" - an ARC set sealed with a key of 1024 bits passes: a guard for A-8")]
        [Property("Finding", "A-8")]
        public async Task An_ARC_set_sealed_with_a_key_of_1024_bits_passes()
        {
            var marker = Marker();
            await AssertArc(SealedWithAKeyOfItsOwn(Message(marker), "bits1024", Bits: 1024), marker, "pass");
        }


        [Test(Description = "RFC 8617 §5.2: the signature validation is that of RFC 6376, whose §3.6.1 has the \"rsa\" key type be \"an ASN.1 DER-encoded [ITU-X660-1997] RSAPublicKey\" - an ARC set sealed with a key published as that passes")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-24")]
        public async Task An_ARC_set_whose_key_is_published_as_an_RSAPublicKey_passes()
        {

            using var key = new TestDkimKey("pkcs1.forwarder.example", "arc");
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.RecordOfAnRsaPublicKey());

            var marker = Marker();
            await AssertArc(TestArc.Seal(Message(marker), key), marker, "pass");

        }


        public static IEnumerable<TestCaseData> KeyRecordsNotToBeUsed()
        {

            TestCaseData Case(String Name, String Label, String TagsBeforeKey)
                => new TestCaseData(Label, TagsBeforeKey).SetName($"An ARC set whose key record is not to be used fails: {Name}")
                                                         .SetProperty("Finding", "A-8");

            yield return Case("h=sha1, the seal rsa-sha256",        "hsha1",     "v=DKIM1; k=rsa; h=sha1; ");
            yield return Case("s=other, a service that is not email", "sother",  "v=DKIM1; k=rsa; s=other; ");
            yield return Case("k=ed25519, the seal rsa-sha256",     "ked25519",  "v=DKIM1; k=ed25519; ");
            yield return Case("k= twice",                           "ktwice",    "v=DKIM1; k=rsa; k=rsa; ");
            yield return Case("v=DKIM1 after k=",                   "vlast",     "k=rsa; v=DKIM1; ");

        }

        [TestCaseSource(nameof(KeyRecordsNotToBeUsed))]
        [Description("RFC 8617 §5.2 imports the signature validation of RFC 6376, and its key records with it - §6.1.2: \"If the \"h=\" tag exists in the public-key record and the hash algorithm implied by the \"a=\" tag in the DKIM-Signature header field is not included in the contents of the \"h=\" tag, the Verifier MUST ignore the key record\"; \"If the public-key data is not suitable for use with the algorithm and key types defined by the \"a=\" and \"k=\" tags ... the Verifier MUST immediately return PERMFAIL\"; §3.6.1, s=: \"Verifiers for a given service type MUST ignore this record if the appropriate type is not listed\"; v=: \"MUST be the first tag in the record\"; §3.2: \"if a tag name does occur more than once, the entire tag-list is invalid\"")]
        public async Task An_ARC_set_whose_key_record_is_not_to_be_used_fails(String Label, String TagsBeforeKey)
        {
            var marker = Marker();
            await AssertArc(SealedWithAKeyOfItsOwn(Message(marker), Label, TagsBeforeKey), marker, "fail");
        }


        public static IEnumerable<TestCaseData> KeyRecordsToBeUsed()
        {

            TestCaseData Case(String Name, String Label, String TagsBeforeKey)
                => new TestCaseData(Label, TagsBeforeKey).SetName($"An ARC set whose key record is as RFC 6376 has it passes: {Name}")
                                                         .SetProperty("Finding", "A-8");

            yield return Case("h=sha1:sha256",                      "hboth",     "v=DKIM1; k=rsa; h=sha1:sha256; ");
            yield return Case("s=email",                            "semail",    "v=DKIM1; k=rsa; s=email; ");
            yield return Case("s=*",                                "sany",      "v=DKIM1; k=rsa; s=*; ");
            yield return Case("no v=",                              "nov",       "k=rsa; ");
            yield return Case("no k=, which is rsa",                "nok",       "v=DKIM1; ");

        }

        [TestCaseSource(nameof(KeyRecordsToBeUsed))]
        [Description("RFC 6376 §3.6.1: h= naming sha256 among others, s=email and s=*, no v= (\"RECOMMENDED\") and no k= (\"rsa\" by default) - an ARC set whose key record is one of these passes: a guard for A-8")]
        public async Task An_ARC_set_whose_key_record_is_as_RFC_6376_has_it_passes(String Label, String TagsBeforeKey)
        {
            var marker = Marker();
            await AssertArc(SealedWithAKeyOfItsOwn(Message(marker), Label, TagsBeforeKey), marker, "pass");
        }

        #endregion

        #region A-9: the ARC-Message-Signature and the ARC-Seal as DKIM takes a signature

        public static IEnumerable<TestCaseData> SetsDkimWouldNotTake()
        {

            TestCaseData Case(String Name, TestArcSealOptions Options)
                => new TestCaseData(Options).SetName($"An ARC set DKIM would not take fails: {Name}")
                                            .SetProperty("Finding", "A-9");

            yield return Case("an AMS without a=",              new TestArcSealOptions { AmsTags  = tags => tags.Replace("a=rsa-sha256; ", "") });
            yield return Case("an AS without a=",               new TestArcSealOptions { SealTags = tags => tags.Replace("a=rsa-sha256; ", "") });
            yield return Case("an AMS that does not sign From", new TestArcSealOptions { SignedHeaders = [ "to", "subject", "date", "message-id" ] });

        }

        [TestCaseSource(nameof(SetsDkimWouldNotTake))]
        [Description("RFC 8617 §4.1.2: \"The AMS header field has the same syntax and semantics as the DKIM-Signature field\"; §4.1.3: the AS takes \"a\", \"b\", \"d\", \"s\", and \"t\" from RFC 6376 §3.5, where a= is REQUIRED; RFC 6376 §6.1.1: \"If any tag listed as \"required\" in Section 3.5 is omitted from the DKIM-Signature header field, the Verifier MUST ignore the DKIM-Signature header field\"; \"If the \"h=\" tag does not include the From header field, the Verifier MUST ignore the DKIM-Signature header field and return PERMFAIL (From field not signed)\"")]
        public async Task An_ARC_set_DKIM_would_not_take_fails(TestArcSealOptions Options)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), Options), marker, "fail");
        }

        [Test(Description = "RFC 6376 §5.4: From is the one field that must be signed - an AMS that signs From alone passes: a guard for A-9")]
        [Property("Finding", "A-9")]
        public async Task An_AMS_that_signs_From_alone_passes()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { SignedHeaders = [ "from" ] }), marker, "pass");
        }

        #endregion

        #region A-10: d= and s= in U-labels

        // RFC 8617 §4.1.4: "In all ARC header fields, the d= and s= tags can contain U-labels", the
        // changes "inherited from DKIM as updated by [RFC8616]" - and RFC 8616 §3: "When a domain
        // name found in a mail header field includes U-labels, those labels are translated to
        // A-labels before being looked up in the DNS, as described in [RFC5891]."

        /// <summary>
        /// The message sealed with a key of its own, under d= and s= as given - its key record
        /// published at the name given, the A-labels of selector._domainkey.domain.
        /// </summary>
        private String SealedUnder(String Message, String Domain, String Selector, String RecordName)
        {

            using var key = new TestDkimKey(Domain, Selector);

            Server.Dns.Answer(RecordName, DNSResourceRecordTypes.TXT, key.Record());

            return TestArc.Seal(Message, key);

        }

        public static IEnumerable<TestCaseData> SetsUnderUnicodeNames()
        {

            TestCaseData Case(String Name, String Domain, String Selector, String RecordName)
                => new TestCaseData(Domain, Selector, RecordName).SetName($"An ARC set whose key is named in U-labels passes: {Name}")
                                                                 .SetProperty("Finding", "A-10");

            yield return Case("d=arc.bücher.test",  "arc.bücher.test",  "arc",        "arc._domainkey.arc.xn--bcher-kva.test");
            yield return Case("s=schlüssel",        "arc.u-label.test", "schlüssel",  "xn--schlssel-95a._domainkey.arc.u-label.test");

        }

        [TestCaseSource(nameof(SetsUnderUnicodeNames))]
        [Description("RFC 8617 §4.1.4: \"In all ARC header fields, the d= and s= tags can contain U-labels\"; RFC 8616 §3: \"When a domain name found in a mail header field includes U-labels, those labels are translated to A-labels before being looked up in the DNS\" - an ARC set sealed under d= or s= in U-labels, on a message sent with SMTPUTF8, its key at the A-labels")]
        public async Task An_ARC_set_whose_key_is_named_in_U_labels_passes(String Domain, String Selector, String RecordName)
        {
            var marker = Marker();
            await AssertArc(SealedUnder(Message(marker), Domain, Selector, RecordName), marker, "pass", Utf8: true);
        }

        [Test(Description = "RFC 8616 §5: \"A-labels remain valid\" - an ARC set sealed under d= in A-labels, on a message sent with SMTPUTF8, passes: a guard for A-10")]
        [Property("Finding", "A-10")]
        public async Task An_ARC_set_whose_key_is_named_in_A_labels_passes()
        {
            var marker = Marker();
            await AssertArc(SealedUnder(Message(marker), "arc2.xn--bcher-kva.test", "arc", "arc._domainkey.arc2.xn--bcher-kva.test"), marker, "pass", Utf8: true);
        }

        #endregion

        #region A-11: the values of the tags of the AMS and the AS

        /// <summary>
        /// The t= the suite's sealer wrote into the tags.
        /// </summary>
        private static Int64 TimestampOf(String Tags)
            => Int64.Parse(Regex.Match(Tags, @"(?:^|;)\s*t=(\d+)").Groups[1].Value);

        private static String WithTimestamp(String Tags, String Value)
            => Regex.Replace(Tags, @"(^|;\s*)t=\d+", "${1}t=" + Value);

        public static IEnumerable<TestCaseData> TagsOfAnUnexpectedValue()
        {

            TestCaseData Case(String Name, TestArcSealOptions Options)
                => new TestCaseData(Options).SetName($"An ARC set with a tag of an unexpected value fails: {Name}")
                                            .SetProperty("Finding", "A-11");

            // sig-t-tag = %x74 [FWS] "=" [FWS] 1*12DIGIT; sig-x-tag the same.
            yield return Case("the AMS with t=yesterday",          new TestArcSealOptions { AmsTags  = tags => WithTimestamp(tags, "yesterday") });
            yield return Case("the AMS with t=-5",                 new TestArcSealOptions { AmsTags  = tags => WithTimestamp(tags, "-5") });
            yield return Case("the AMS with x=tomorrow",           new TestArcSealOptions { AmsTags  = tags => tags + "; x=tomorrow" });
            // "The value of the "x=" tag MUST be greater than the value of the "t=" tag if both are present."
            yield return Case("the AMS with x= the same as t=",    new TestArcSealOptions { AmsTags  = tags => tags + $"; x={TimestampOf(tags)}" });
            yield return Case("the AMS with x= an hour before t=", new TestArcSealOptions { AmsTags  = tags => tags + $"; x={TimestampOf(tags) - 3600}" });
            // sig-l-tag = %x6c [FWS] "=" [FWS] 1*76DIGIT, "MUST NOT be larger than the actual number of octets in the canonicalized message body".
            yield return Case("the AMS with l=abc",                new TestArcSealOptions { AmsTags  = tags => tags + "; l=abc" });
            yield return Case("the AMS with l=1000, of a body of 23 octets", new TestArcSealOptions { AmsTags = tags => tags + "; l=1000" });
            // "The only option defined for the "dns" query type is "txt", which MUST be included"; "Unrecognized query mechanisms MUST be ignored".
            yield return Case("the AMS with q=dns, without txt",   new TestArcSealOptions { AmsTags  = tags => tags + "; q=dns" });
            yield return Case("the AMS with q=foo/bar",            new TestArcSealOptions { AmsTags  = tags => tags + "; q=foo/bar" });
            yield return Case("the AS with t=yesterday",           new TestArcSealOptions { SealTags = tags => WithTimestamp(tags, "yesterday") });

        }

        [TestCaseSource(nameof(TagsOfAnUnexpectedValue))]
        [Description("RFC 8617 §4.1.2: \"The AMS header field has the same syntax and semantics as the DKIM-Signature field\"; §4.1.3: the AS takes t= from RFC 6376 §3.5 - where t= and x= are 1*12DIGIT, \"The value of the \"x=\" tag MUST be greater than the value of the \"t=\" tag if both are present\", l= is 1*76DIGIT and \"MUST NOT be larger than the actual number of octets in the canonicalized message body\", and of q= \"the only valid value is \"dns/txt\"\"; RFC 6376 §6.1.1: \"any inconsistency or unexpected values MUST cause the header field to be completely ignored and the Verifier to return PERMFAIL (signature syntax error)\"")]
        public async Task An_ARC_set_with_a_tag_of_an_unexpected_value_fails(TestArcSealOptions Options)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), Options), marker, "fail");
        }

        public static IEnumerable<TestCaseData> TagsAsRfc6376HasThem()
        {

            TestCaseData Case(String Name, TestArcSealOptions Options)
                => new TestCaseData(Options).SetName($"An ARC set with tags as RFC 6376 has them passes: {Name}")
                                            .SetProperty("Finding", "A-11");

            yield return Case("the AMS with x= a day after t=",           new TestArcSealOptions { AmsTags = tags => tags + $"; x={TimestampOf(tags) + 86400}" });
            yield return Case("the AMS with l= the 23 octets of the body", new TestArcSealOptions { AmsTags = tags => tags + "; l=23" });
            yield return Case("the AMS with q=dns/txt",                    new TestArcSealOptions { AmsTags = tags => tags + "; q=dns/txt" });
            yield return Case("the AMS with q=foo/bar:dns/txt",            new TestArcSealOptions { AmsTags = tags => tags + "; q=foo/bar:dns/txt" });

        }

        [TestCaseSource(nameof(TagsAsRfc6376HasThem))]
        [Description("RFC 6376 §3.5: an x= after t=, an l= of the length of the canonicalized body - \"Hello through a list.\" and CRLF, 23 octets - and a q= with dns/txt (\"Unrecognized query mechanisms MUST be ignored\") - an ARC set whose AMS has one of these passes: a guard for A-11")]
        public async Task An_ARC_set_with_tags_as_RFC_6376_has_them_passes(TestArcSealOptions Options)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), Options), marker, "pass");
        }

        #endregion


        #region A-14: the instance as the grammar writes it

        [TestCase("+1",  TestName = "An ARC set whose instance is written +1 fails")]
        [TestCase("+01", TestName = "An ARC set whose instance is written +01 fails")]
        [Description("RFC 8617 §3.9: position = 1*2DIGIT, instance = [CFWS] %s\"i\" [CFWS] \"=\" [CFWS] position; §5.2 step 3: \"Each ARC Set MUST contain exactly one each of the three ARC header fields (AAR, AMS, and AS)\", \"If any of these conditions are not met, the Chain Validation Status is \"fail\"\" - three ARC header fields whose i= is no position are no ARC set of instance 1, though signed as written")]
        [Property("Finding", "A-14")]
        public async Task An_ARC_set_whose_instance_is_no_position_fails(String Instance)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { InstanceText = Instance }), marker, "fail");
        }

        [TestCase("01",  TestName = "An ARC set whose instance is written 01 passes (a guard for A-14)")]
        [TestCase("1",   TestName = "An ARC set whose instance is written 1 passes (a guard for A-14)")]
        [Description("RFC 8617 §3.9: position = 1*2DIGIT - \"01\" is a position, the instance 1")]
        [Property("Finding", "A-14")]
        public async Task An_ARC_set_whose_instance_is_a_position_passes(String Instance)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { InstanceText = Instance }), marker, "pass");
        }

        #endregion

    }


    /// <summary>
    /// An ARC instance number as no chain can have: the validation must end at once (RFC 8617
    /// §5.2 step 1). On its own fixture: where it does not end, the session it hangs is this one's.
    /// </summary>
    [TestFixture]
    public sealed class ArcInstanceLimitTests : HermodServerTestBase
    {

        [Test(Description = "RFC 8617 §4.2.1: \"Instance tag values can range from 1-50 (inclusive)\"; §5.2 step 1 - beyond, the chain fails, and the message is answered without delay")]
        [Property("Finding", "A-1")]
        public async Task An_instance_number_beyond_50_is_answered_at_once()
        {

            var marker  = Marker();
            var message = "ARC-Seal: i=2147483647; a=rsa-sha256; cv=none; d=forwarder.example; s=arc; t=1763546400; b=AAAA\r\n" +
                          "ARC-Message-Signature: i=2147483647; a=rsa-sha256; c=relaxed/relaxed; d=forwarder.example; s=arc; h=from; bh=AAAA; b=AAAA\r\n" +
                          "ARC-Authentication-Results: i=2147483647; forwarder.example; spf=pass\r\n" +
                          "From: <news@origin.example>\r\n" +
                          "To: <alice@hermod.test>\r\n" +
                          $"Subject: {marker}\r\n" +
                          "\r\n" +
                          "Hello.\r\n";

            await using var client = await Server.ConnectAndEhloAsync("mx.forwarder.example");
            await client.EnvelopeAsync("list@forwarder.example", "alice@hermod.test");

            SmtpReply? final = null;

            try
            {
                (_, final) = await client.DataAsync(message);
            }
            catch (TimeoutException)
            {
            }

            Assert.That(final?.Code, Is.EqualTo(250), "no answer within 10 s to the end of the data - the validator is still counting instances" + Explain(client));

        }

    }


    /// <summary>
    /// RFC 8617 §4 and §5.1 as Hermod's <see cref="ArcSealer"/> seals - Hermod's server never
    /// calls it; a forwarder built on Hermod would. What it seals is validated by the suite's
    /// own validator (<see cref="TestArc.Validate"/>).
    /// </summary>
    [TestFixture]
    public sealed partial class ArcSealerTests
    {

        private static String Message()

            => "From: <news@origin.example>\r\n" +
               "To: <list@forwarder.example>\r\n" +
               "Subject: sealed\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@origin.example>\r\n" +
               "Date: Thu, 19 Nov 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello through a list.\r\n";

        private static ArcSealer Sealer(TestDkimKey Key, String? SignedHeaders = null)

            => new (SignedHeaders is null
                        ? new ArcConfig { Domain = Key.Domain, Selector = Key.Selector, PrivateKeyPem = Key.ExportPrivateKeyPem() }
                        : new ArcConfig { Domain = Key.Domain, Selector = Key.Selector, PrivateKeyPem = Key.ExportPrivateKeyPem(), SignedHeaders = SignedHeaders },
                    new CapturingLogger());


        [Test(Description = "RFC 8617 §5.1: the first set - i=1, cv=none, an AMS without v=, an AS without h= - validates with the suite's validator")]
        public void A_first_seal_validates()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");
            using var rsa    = key.PublicKey();

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "spf=pass smtp.mailfrom=origin.example", ArcResult.None);
            var seal         = TestArc.Tags(TestArc.Header(sealed_, TestArc.AS).Single());
            var ams          = TestArc.Tags(TestArc.Header(sealed_, TestArc.AMS).Single());

            Assert.Multiple(() => {
                Assert.That(TestArc.Validate(sealed_, rsa),  Is.EqualTo(("pass", "1 ARC set(s)")));
                Assert.That(seal["i"],                       Is.EqualTo("1"));
                Assert.That(seal["cv"],                      Is.EqualTo("none"));
                Assert.That(seal.ContainsKey("h"),           Is.False, "§4.1.3: no h= in the AS");
                Assert.That(ams.ContainsKey("v"),            Is.False, "§4.1.2: no v= in the AMS");
            });

        }

        [Test(Description = "RFC 8617 §5.1: on a chain that passed, the next set has the next instance and cv=pass - and the chain still validates")]
        public void A_seal_on_a_passing_chain_says_cv_pass()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");
            using var rsa    = key.PublicKey();

            var received     = TestArc.Seal(TestArc.Seal(Message(), key), key);
            var sealed_      = Sealer(key).Seal(received, "relay.example", "arc=pass", ArcResult.Pass);
            var seal         = TestArc.Tags(TestArc.Header(sealed_, TestArc.AS).First(value => TestArc.InstanceOf(value) == 3));

            Assert.Multiple(() => {
                Assert.That(TestArc.Validate(sealed_, rsa).Status,  Is.EqualTo("pass"), TestArc.Validate(sealed_, rsa).Detail);
                Assert.That(seal["cv"],                             Is.EqualTo("pass"));
            });

        }

        [Test(Description = "RFC 8617 §5.1 step 2: with the most recent AS reporting cv=fail, \"there is no need to proceed and the algorithm stops here\" - no further set")]
        [Property("Finding", "A-4")]
        public void A_chain_that_failed_is_not_sealed_again()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var received     = TestArc.Seal(TestArc.Seal(Message(), key), key, new TestArcSealOptions { Cv = "fail" });
            var sealed_      = Sealer(key).Seal(received, "relay.example", "arc=fail", ArcResult.Fail);

            Assert.That(TestArc.Header(sealed_, TestArc.AS), Has.Count.EqualTo(2), "the two sets it came with, no third");

        }

        [Test(Description = "RFC 8617 §4.1.2: in the AMS, \"ARC-related header fields (ARC-Authentication-Results, ARC-Message-Signature, and ARC-Seal) MUST NOT be included\" - not even when the configuration names them")]
        [Property("Finding", "A-5")]
        public void The_AMS_signs_no_ARC_header_field()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var received     = TestArc.Seal(Message(), key);
            var sealed_      = Sealer(key, "from:to:subject:arc-seal:arc-message-signature:arc-authentication-results").
                                   Seal(received, "relay.example", "arc=pass", ArcResult.Pass);
            var h            = TestArc.Tags(TestArc.Header(sealed_, TestArc.AMS).First(value => TestArc.InstanceOf(value) == 2))["h"];

            Assert.That(h.Split(':').Select(name => name.Trim().ToLowerInvariant()), Has.None.StartsWith("arc-"), "h=" + h);

        }


        [TestCase("to:subject", TestName = "A sealer configured without From signs From in the AMS all the same: to:subject")]
        [TestCase("",           TestName = "A sealer configured without From signs From in the AMS all the same: nothing configured")]
        [Description("RFC 8617 §4.1.2: the AMS \"is syntactically and semantically identical to a DKIM-Signature header field\", and RFC 6376 §5.4: \"The From header field MUST be signed (that is, included in the \"h=\" tag of the resulting DKIM-Signature header field)\" - whatever the configuration names")]
        [Property("Finding", "A-7")]
        public void A_sealer_configured_without_From_signs_From_all_the_same(String SignedHeaders)
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");
            using var rsa    = key.PublicKey();

            var sealed_      = Sealer(key, SignedHeaders).Seal(Message(), "forwarder.example", "spf=pass smtp.mailfrom=origin.example", ArcResult.None);
            var h            = TestArc.Tags(TestArc.Header(sealed_, TestArc.AMS).Single())["h"];

            Assert.Multiple(() => {
                Assert.That(h.Split(':').Select(name => name.Trim().ToLowerInvariant()), Does.Contain("from"), "h=" + h);
                Assert.That(TestArc.Validate(sealed_, rsa), Is.EqualTo(("pass", "1 ARC set(s)")), sealed_);
            });

        }


        [Test(Description = "RFC 6376 §5.4: the AMS of the default configuration signs From (a guard for A-7)")]
        [Property("Finding", "A-7")]
        public void The_AMS_of_the_default_configuration_signs_From()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "spf=pass smtp.mailfrom=origin.example", ArcResult.None);
            var h            = TestArc.Tags(TestArc.Header(sealed_, TestArc.AMS).Single())["h"];

            Assert.That(h.Split(':').Select(name => name.Trim().ToLowerInvariant()), Does.Contain("from"), "h=" + h);

        }


        private static String Aar(String Sealed)
            => Regex.Replace(TestArc.Header(Sealed, TestArc.AAR).Single(), @"\s+", " ");


        [TestCase("",   TestName = "An AAR of a hop that authenticated nothing says none: no results")]
        [TestCase(" ",  TestName = "An AAR of a hop that authenticated nothing says none: white space")]
        [Description("RFC 8617 §4.1.1: arc-info = instance [CFWS] \";\" authres-payload, and RFC 8601 §2.2: authres-payload = [CFWS] authserv-id [ CFWS authres-version ] ( no-result / 1*resinfo ) [CFWS] CRLF, no-result = [CFWS] \";\" [CFWS] \"none\" - \"the special case of \"none\" is used to indicate that no message authentication was performed\". \"i=1; forwarder.example\" has neither")]
        [Property("Finding", "A-12")]
        public void An_AAR_of_a_hop_that_authenticated_nothing_says_none(String Results)
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", Results, ArcResult.None);

            Assert.That(Aar(sealed_), Is.EqualTo("i=1; forwarder.example; none"), sealed_);

        }


        [Test(Description = "RFC 8617 §4.1.1: the AAR is the instance, then the authres-payload of RFC 8601 §2.2 - the authserv-id, then the results it was given: a guard for A-12")]
        [Property("Finding", "A-12")]
        public void An_AAR_carries_the_results_after_the_authserv_id()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "spf=pass smtp.mailfrom=origin.example", ArcResult.None);

            Assert.That(Aar(sealed_), Is.EqualTo("i=1; forwarder.example; spf=pass smtp.mailfrom=origin.example"), sealed_);

        }

    }

}
