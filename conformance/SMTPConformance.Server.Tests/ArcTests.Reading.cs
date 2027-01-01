using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// How the header fields of an ARC set are read (RFC 8617 §3.9, §4.1): the
    /// ARC-Authentication-Results field is an authres-payload after its instance and no tag-list,
    /// comments may surround the instance, and the names of tags are case-sensitive.
    /// </summary>
    public sealed partial class ArcValidationTests
    {

        #region A-15: the AAR is no tag-list

        [TestCase("dkim=pass header.d=origin.example; dkim=pass header.d=esp.example; spf=pass smtp.mailfrom=origin.example",
                  Category = TestCategories.KnownIssue, TestName = "An ARC set whose AAR has the results of two DKIM signatures passes")]
        [TestCase("dkim=pass (good signature) header.i=@origin.example; dkim=fail (bad signature) header.i=@esp.example",
                  Category = TestCategories.KnownIssue, TestName = "An ARC set whose AAR has one DKIM signature that passed and one that failed passes")]
        [TestCase("spf=pass smtp.mailfrom=origin.example; spf=none smtp.helo=mail.origin.example; dmarc=pass header.from=origin.example",
                  Category = TestCategories.KnownIssue, TestName = "An ARC set whose AAR has the SPF results of two identities passes")]
        [TestCase("spf=pass (a comment; i=2) smtp.mailfrom=origin.example",
                  Category = TestCategories.KnownIssue, TestName = "An ARC set whose AAR has a semicolon and i=2 in a comment passes")]
        [TestCase("dkim=pass header.d=origin.example; spf=pass smtp.mailfrom=origin.example; dmarc=pass header.from=origin.example",
                                                        TestName = "An ARC set whose AAR has one result of each method passes (a guard for A-15)")]
        [TestCase("none",                               TestName = "An ARC set whose AAR has no result passes (a guard for A-15)")]
        [Description("RFC 8617 §4.1.1: arc-info = instance [CFWS] \";\" authres-payload, and \"the AAR MUST contain the combined authres-payload with all of the authentication results from within the participating ADMD\"; RFC 8601 §2.2: 1*resinfo, and its Appendix B.6 has two dkim= in one field. That a tag-list has no tag twice (RFC 6376 §3.2) says nothing about the AAR: it is none")]
        [Property("Finding", "A-15")]
        public async Task An_AAR_may_have_more_than_one_result_of_a_method(String AuthResults)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { AuthResults = AuthResults }), marker, "pass");
        }

        [Test(Description = "RFC 8617 §4.1.1, §5.2: the chain of two hops that each report two DKIM signatures passes")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-15")]
        public async Task Two_ARC_sets_whose_AARs_have_two_DKIM_results_each_pass()
        {
            var marker  = Marker();
            var options = new TestArcSealOptions { AuthResults = "dkim=pass header.d=origin.example; dkim=pass header.d=esp.example" };
            await AssertArc(Sealed(Message(marker), options, options), marker, "pass");
        }

        [Test(Description = "RFC 8617 §5.2 step 6: the AS covers the AAR - one of two DKIM results changed after sealing makes the chain fail (a guard for A-15)")]
        [Property("Finding", "A-15")]
        public async Task An_AAR_with_two_DKIM_results_changed_after_sealing_fails()
        {
            var marker  = Marker();
            var sealed_ = Sealed(Message(marker), new TestArcSealOptions { AuthResults = "dkim=pass header.d=origin.example; dkim=fail header.d=esp.example" });
            await AssertArc(sealed_.Replace("dkim=fail", "dkim=pass"), marker, "fail");
        }

        #endregion

        #region A-16: comments around the instance

        [TestCase("1 (the first hop)", Category = TestCategories.KnownIssue, TestName = "An ARC set with a comment after its instance passes")]
        [TestCase("(hop) 1",           Category = TestCategories.KnownIssue, TestName = "An ARC set with a comment before the number of its instance passes")]
        [TestCase("1\r\n\t",                                                 TestName = "An ARC set folded after its instance passes (a guard for A-16)")]
        [Description("RFC 8617 §3.9: instance = [CFWS] %s\"i\" [CFWS] \"=\" [CFWS] position; §4.1.1 to §4.1.3: arc-info = instance [CFWS] \";\" authres-payload, arc-ams-info = instance [CFWS] \";\" tag-list, arc-as-info = instance [CFWS] \";\" tag-list - CFWS is comments and folding white space (RFC 5322 §3.2.2)")]
        [Property("Finding", "A-16")]
        public async Task An_instance_may_have_comments_around_it(String Instance)
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { InstanceText = Instance }), marker, "pass");
        }

        [Test(Description = "RFC 8617 §3.9: position = 1*2DIGIT - an instance that is written in a comment alone is none, and the chain fails (a guard for A-16)")]
        [Property("Finding", "A-16")]
        public async Task An_instance_in_a_comment_alone_is_none()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { InstanceText = "(1)" }), marker, "fail");
        }

        #endregion

        #region A-17: the names of tags are case-sensitive

        [Test(Description = "RFC 6376 §3.2, whose tag-lists the AMS and the AS have (RFC 8617 §4.1.2, §4.1.3): \"Tags MUST be interpreted in a case-sensitive manner\", and \"Unrecognized tags MUST be ignored\" - B=, D= and H= are tags nobody knows, beside b=, d= and h=")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-17")]
        public async Task Unknown_tags_that_differ_from_known_ones_in_case_are_ignored()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions {
                                                        AmsTags   = tags => tags + "; H=x; D=y",
                                                        SealTags  = tags => tags + "; D=x; CV=fail"
                                                    }), marker, "pass");
        }

        [Test(Description = "RFC 6376 §3.2: \"Tags MUST be interpreted in a case-sensitive manner\"; RFC 8617 §3.9: seal-cv-tag = %s\"cv\" ..., the %s of RFC 7405 a case-sensitive string - an AS with CV= and no cv= has no chain validation status, and §5.2 step 3 has the chain fail")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-17")]
        public async Task An_ARC_Seal_with_CV_in_capitals_has_no_cv()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions { SealTags = tags => tags.Replace("cv=none", "CV=none") }), marker, "fail");
        }

        [Test(Description = "RFC 8617 §3.9: instance = [CFWS] %s\"i\" ... - I= is no instance, and the header fields of the set belong to none")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-17")]
        public async Task An_instance_tag_in_capitals_is_no_instance()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions {
                                                        AmsTags   = tags => tags.Replace("i=1;", "I=1;"),
                                                        SealTags  = tags => tags.Replace("i=1;", "I=1;")
                                                    }), marker, "fail");
        }

        [Test(Description = "RFC 6376 §3.2: \"Unrecognized tags MUST be ignored\"; RFC 8617 §4.1.2: \"if seen, a version tag MUST be ignored\" - an AMS with v= and an unknown tag passes (a guard for A-17)")]
        [Property("Finding", "A-17")]
        public async Task Unknown_tags_and_a_version_are_ignored()
        {
            var marker = Marker();
            await AssertArc(Sealed(Message(marker), new TestArcSealOptions {
                                                        AmsTags   = tags => tags + "; v=7; unknown=x",
                                                        SealTags  = tags => tags + "; unknown=x"
                                                    }), marker, "pass");
        }

        #endregion

    }


    /// <summary>
    /// The key an <see cref="ArcSealer"/> names and uses, and what its ARC-Message-Signature signs.
    /// </summary>
    public sealed partial class ArcSealerTests
    {

        private static String Ams(String Sealed)
            => TestArc.Header(Sealed, TestArc.AMS).First();

        private static IReadOnlyList<String> SignedNames(String Sealed)
            => [ .. TestArc.Tags(Ams(Sealed))["h"].Split(':').Select(name => name.Trim().ToLowerInvariant()) ];

        #region A-18: the domain and the selector in A-labels

        [Test(Description = "RFC 6376 §3.5, whose d= and s= the AMS and the AS have (RFC 8617 §4.1.2, §4.1.3): \"Internationalized domain names MUST be encoded as A-labels\", \"Internationalized selector names MUST be encoded as A-labels\" - a sealer configured in U-labels writes A-labels")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-18")]
        public void A_sealer_configured_in_U_labels_names_its_key_in_A_labels()
        {

            using var key    = new TestDkimKey("bücher.example", "schlüssel");

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "none", ArcResult.None);
            var ams          = TestArc.Tags(Ams(sealed_));
            var seal         = TestArc.Tags(TestArc.Header(sealed_, TestArc.AS).Single());

            Assert.Multiple(() => {
                Assert.That((ams ["d"], ams ["s"]), Is.EqualTo(("xn--bcher-kva.example", "xn--schlssel-95a")), "AMS");
                Assert.That((seal["d"], seal["s"]), Is.EqualTo(("xn--bcher-kva.example", "xn--schlssel-95a")), "AS");
            });

        }

        [Test(Description = "RFC 6376 §3.5: a sealer configured in A-labels writes them as they are (a guard for A-18)")]
        [Property("Finding", "A-18")]
        public void A_sealer_configured_in_A_labels_names_its_key_as_it_is()
        {

            using var key    = new TestDkimKey("xn--bcher-kva.example", "arc");
            using var rsa    = key.PublicKey();

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "none", ArcResult.None);
            var seal         = TestArc.Tags(TestArc.Header(sealed_, TestArc.AS).Single());

            Assert.Multiple(() => {
                Assert.That((seal["d"], seal["s"]),         Is.EqualTo(("xn--bcher-kva.example", "arc")));
                Assert.That(TestArc.Validate(sealed_, rsa), Is.EqualTo(("pass", "1 ARC set(s)")), sealed_);
            });

        }

        #endregion

        #region A-19: a key too short

        [TestCase( 512, Category = TestCategories.KnownIssue, TestName = "A sealer takes no key of 512 bits")]
        [TestCase( 768, Category = TestCategories.KnownIssue, TestName = "A sealer takes no key of 768 bits")]
        [Description("RFC 8301 §3.2, which updates the signatures of RFC 6376 that ARC makes (RFC 8617 §4.1.2, §4.1.3): \"Signers MUST use RSA keys of at least 1024 bits for all keys\" - Hermod's DKIM signer refuses such a key, and every verifier the seals made with it")]
        [Property("Finding", "A-19")]
        public void A_sealer_takes_no_short_key(Int32 Bits)
        {

            using var key = new TestDkimKey("forwarder.example", "arc", Bits);

            Assert.That(() => Sealer(key), Throws.InstanceOf<ArgumentException>());

        }

        [Test(Description = "RFC 8301 §3.2: 1024 bits are enough (a guard for A-19)")]
        [Property("Finding", "A-19")]
        public void A_sealer_takes_a_key_of_1024_bits()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc", 1024);
            using var rsa    = key.PublicKey();

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "none", ArcResult.None);

            Assert.That(TestArc.Validate(sealed_, rsa), Is.EqualTo(("pass", "1 ARC set(s)")), sealed_);

        }

        #endregion

        #region A-20, A-21: what the AMS signs

        [Test(Description = "RFC 8617 §4.1.2: \"Authentication-Results header fields MUST NOT be included in AMS signatures as they are likely to be deleted by downstream ADMDs\" - not even when the configuration names them")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-20")]
        public void The_AMS_signs_no_Authentication_Results()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var sealed_      = Sealer(key, "from:to:subject:Authentication-Results").
                                   Seal("Authentication-Results: forwarder.example; spf=pass smtp.mailfrom=origin.example\r\n" + Message(), "forwarder.example", "none", ArcResult.None);

            Assert.That(SignedNames(sealed_), Is.EquivalentTo([ "from", "to", "subject" ]));

        }

        [TestCase(1, TestName = "The AMS signs the DKIM signature of the message")]
        [TestCase(2, TestName = "The AMS signs both DKIM signatures of the message")]
        [Description("RFC 8617 §4.1.2: \"To preserve the ability to verify the integrity of a message, the signature of the AMS header field SHOULD include any DKIM-Signature header fields already present in the message\" - a SHOULD; of two fields of a name, h= names it twice (RFC 6376 §5.4.2)")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "A-21")]
        public void The_AMS_signs_the_DKIM_signatures_of_the_message(Int32 Signatures)
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");
            using var origin = new TestDkimKey("origin.example",    "one");
            using var rsa    = key.PublicKey();

            var message      = Message();
            for (var i = 0; i < Signatures; i++)
                message      = origin.Sign(message, "from", "subject");

            var sealed_      = Sealer(key).Seal(message, "forwarder.example", "dkim=pass header.d=origin.example", ArcResult.None);

            Assert.Multiple(() => {
                Assert.That(SignedNames(sealed_).Count(name => name == "dkim-signature"), Is.EqualTo(Signatures), Ams(sealed_));
                Assert.That(TestArc.Validate(sealed_, rsa),                               Is.EqualTo(("pass", "1 ARC set(s)")), sealed_);
            });

        }

        [Test(Description = "RFC 8617 §4.1.2: a message without a DKIM-Signature is sealed without one in h= (a guard for A-21)")]
        [Property("Finding", "A-21")]
        public void The_AMS_of_a_message_without_a_DKIM_signature_names_none()
        {

            using var key    = new TestDkimKey("forwarder.example", "arc");

            var sealed_      = Sealer(key).Seal(Message(), "forwarder.example", "none", ArcResult.None);

            Assert.That(SignedNames(sealed_), Has.None.EqualTo("dkim-signature"), Ams(sealed_));

        }

        #endregion

    }

}
