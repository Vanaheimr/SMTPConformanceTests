using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What is no tag-list (RFC 6376 §3.2) - an empty tag-spec, one without "=", a tag-name that is
    /// none - in a DKIM-Signature and in a key record; and the i= tag, which is in
    /// dkim-quoted-printable (§3.5). The signatures are valid over what they sign.
    /// </summary>
    public sealed partial class DkimTagListTests
    {

        #region V-59: a tag-list that is none

        private static IEnumerable<TestCaseData> NoTagLists(String What)
        {

            TestCaseData Case(String Name, String Tags)
                => new TestCaseData(Tags).SetName($"{What} whose tag-list is none is not used: {Name}").
                                          SetProperty("Finding", "V-59").
                                          SetCategory(TestCategories.KnownIssue);

            yield return Case("an empty tag-spec",              "; ");
            yield return Case("a tag-spec without \"=\"",       "x; ");
            yield return Case("a tag-name that is no name",     "_=1; ");
            yield return Case("a tag-spec without a tag-name",  "=1; ");

        }

        private static IEnumerable<TestCaseData> SignaturesOfNoTagList()  => NoTagLists("A DKIM-Signature");
        private static IEnumerable<TestCaseData> KeyRecordsOfNoTagList()  => NoTagLists("A key record");


        [TestCaseSource(nameof(SignaturesOfNoTagList))]
        [Description("RFC 6376 §3.2: tag-list = tag-spec *( \";\" tag-spec ) [ \";\" ], tag-spec = [FWS] tag-name [FWS] \"=\" [FWS] tag-value [FWS], tag-name = ALPHA *ALNUMPUNC; §6.1.1: \"Implementers MUST meticulously validate the format and values in the DKIM-Signature header field; any inconsistency or unexpected values MUST cause the header field to be completely ignored and the Verifier to return PERMFAIL (signature syntax error)\"")]
        public async Task A_DKIM_Signature_whose_tag_list_is_none_is_ignored(String Tags)
        {

            using var key = new TestDkimKey(Author);

            var signed = key.Sign(Message(), tags => tags.Replace("v=1; ", "v=1; " + Tags));

            Assert.That(signed, Does.Contain("v=1; " + Tags), "the signature is written as the test wants it");

            var (result, details, _) = await Verify(Publish(key), signed);

            Assert.That(result, Is.EqualTo(DkimResult.PermError), details);

        }


        [TestCaseSource(nameof(KeyRecordsOfNoTagList))]
        [Description("RFC 6376 §3.6.1: the key record is a tag-list as described in §3.2; §6.1.2, step 5: \"If the result returned from the query does not adhere to the format defined in this specification, the Verifier MUST ignore the key record and return PERMFAIL (key syntax error). Verifiers are urged to validate the syntax of key records carefully to avoid attempted attacks\"")]
        public async Task A_key_record_whose_tag_list_is_none_is_ignored(String Tags)
        {

            using var key = new TestDkimKey(Author);

            var (result, details, _) = await Verify(Publish(key, "v=DKIM1; k=rsa; " + Tags), key.Sign(Message()));

            Assert.That(result, Is.EqualTo(DkimResult.PermError), details);

        }


        [TestCase("y=; ",       "",    TestName = "A DKIM tag-list is one: an unknown tag with an empty value")]
        [TestCase("y_1=a=b; ",  "",    TestName = "A DKIM tag-list is one: an unknown tag with \"=\" in its value")]
        [TestCase("",           ";",   TestName = "A DKIM tag-list is one: a semicolon behind the last tag")]
        [TestCase("",           "; ",  TestName = "A DKIM tag-list is one: a semicolon and white space behind the last tag")]
        [Property("Finding", "V-59")]
        [Description("RFC 6376 §3.2: tag-value = [ tval *( 1*(WSP / FWS) tval ) ], \"Tags that have an empty value are not the same as omitted tags\"; \"Unrecognized tags MUST be ignored\"; a semicolon may end the list - in the signature and in the key record; guards for V-59")]
        public async Task What_is_a_tag_list_stays_one(String Tags, String End)
        {

            using var key = new TestDkimKey(Author);

            var dns = new StubDnsClient();
            dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT,
                       new TXT(DNSServiceName.Parse(key.RecordName), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                               key.Record("v=DKIM1; k=rsa; " + Tags).Text + End));

            var signed = key.Sign(Message(), tags => tags.Replace("v=1; ", "v=1; " + Tags));

            var (result, details, _) = await Verify(dns, signed);

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }

        #endregion

        #region V-60: i= in dkim-quoted-printable

        private async Task<(DkimResult Result, String? Details)> WithIdentity(String Identity)
        {

            using var key = new TestDkimKey(Author);

            var signed = key.Sign(Message(), tags => $"{tags}; i={Identity}");
            var (result, details, _) = await Verify(Publish(key), signed);

            return (result, details);

        }


        [TestCase("news@author=2Etest",     TestName = "The i= of a DKIM-Signature is read as dkim-quoted-printable: a dot of the domain",   Category = TestCategories.KnownIssue)]
        [TestCase("news=40author.test",     TestName = "The i= of a DKIM-Signature is read as dkim-quoted-printable: the at sign",           Category = TestCategories.KnownIssue)]
        [Property("Finding", "V-60")]
        [Description("RFC 6376 §3.5: i= \"The Agent or User Identifier (AUID) on behalf of which the SDID is taking responsibility (dkim-quoted-printable; OPTIONAL ...)\", and §2.11: an octet \"=\" 2HEXDIG stands for itself - its domain is that of d=")]
        public async Task The_identity_of_a_signature_is_read_as_dkim_quoted_printable(String Identity)
        {

            var (result, details) = await WithIdentity(Identity.Replace("author.test", Author).Replace("author=2Etest", Author.Replace(".", "=2E")));

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [TestCase("news=2Bletter@{0}",        true,   TestName = "The i= of a DKIM-Signature with an encoded character in its local part is within d=")]
        [TestCase("news@{0}=2Eelsewhere.test", false, TestName = "The i= of a DKIM-Signature is not within d= when it goes on behind it")]
        [TestCase("news@elsewhere=2Etest",    false,  TestName = "The i= of a DKIM-Signature is not within d= when it is another domain")]
        [Property("Finding", "V-60")]
        [Description("RFC 6376 §6.1.1: \"Verifiers MUST confirm that the domain specified in the \"d=\" tag is the same as or a parent domain of the domain part of the \"i=\" tag. If not, the DKIM-Signature header field MUST be ignored\"; guards for V-60")]
        public async Task The_domain_of_the_identity_is_compared(String Identity, Boolean Passes)
        {

            var (result, details) = await WithIdentity(String.Format(Identity, Author));

            Assert.That(result == DkimResult.Pass, Is.EqualTo(Passes), $"{result}: {details}");

        }

        #endregion

    }

}
