using System.Net;
using System.Security.Cryptography;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 9990 and RFC 9991, which replace what RFC 7489 §7 says about reports since May 2026: the
    /// aggregate report has a schema and an XML namespace of its own, and who may receive a report is
    /// decided by the Organizational Domains of the DNS Tree Walk (RFC 9989 §4.10). The messages are
    /// evaluated by <see cref="DNSVerifier"/>, as the server evaluates them, and the evaluation is
    /// what the report is made of.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        #region Setup

        private const String DmarcNamespace = "urn:ietf:params:xml:ns:dmarc-2.0";

        /// <summary>
        /// The schema of RFC 9990 Appendix A, as the RFC has it.
        /// </summary>
        private static readonly Lazy<XmlSchemaSet> Rfc9990Schema = new (() => {

            using var file    = typeof(DmarcReportTests).Assembly.GetManifestResourceStream("rfc9990.xsd")
                                    ?? throw new InvalidOperationException("rfc9990.xsd is not embedded");
            using var reader  = XmlReader.Create(file);

            var schemas = new XmlSchemaSet();
            schemas.Add(DmarcNamespace, reader);
            schemas.Compile();

            return schemas;

        });

        /// <summary>
        /// What the schema finds wrong with a report: nothing, when it is one of RFC 9990.
        /// </summary>
        private static String[] Violations(XDocument Report)
        {

            var violations = new List<String>();

            if (Report.Root?.Name != XName.Get("feedback", DmarcNamespace))
                violations.Add($"the root element is {Report.Root?.Name}");

            // Whatever else is wrong is found as well: the elements without a namespace as if they had it.
            var report = new XDocument(Report);

            foreach (var element in report.Descendants().Where(element => element.Name.Namespace == XNamespace.None).ToArray())
                element.Name = XName.Get(element.Name.LocalName, DmarcNamespace);

            report.Validate(Rfc9990Schema.Value, (_, violation) => violations.Add(violation.Message));

            return [ .. violations ];

        }

        /// <summary>
        /// A message as the server evaluates it: the DMARC records of the reporter's DNS, the
        /// From domain, the reverse-path, and the domains that signed it.
        /// </summary>
        private static async Task<DmarcEvaluation> Evaluate(Reporter  Reporter,
                                                            String    From       = "policy.test",
                                                            String    MailFrom   = "bounce@bounces.unrelated.test",
                                                            String[]? SignedBy   = null)
        {

            var message = $"From: <news@{From}>\r\nTo: <alice@hermod.test>\r\nSubject: DMARC\r\n" +
                          $"Message-ID: <{Guid.NewGuid():N}@{From}>\r\nDate: Fri, 01 Jan 2027 10:00:00 +0000\r\n\r\nHello.\r\n";

            foreach (var signer in SignedBy ?? [])
            {
                using var key = new TestDkimKey(signer);
                Reporter.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());
                message = key.Sign(message);
            }

            var domain = MailFrom.Length > 0 ? MailFrom[(MailFrom.IndexOf('@') + 1)..] : "mx.unrelated.test";
            var result = await new DNSVerifier(Reporter.Dns, new CapturingLogger()).
                                   VerifyAsync(domain, source, MailFrom, "mx.unrelated.test", EMailMessage.Parse(message));

            return result.DmarcDetail ?? throw new AssertionException($"no DMARC evaluation: dmarc={result.Dmarc}");

        }

        private static void Publish(Reporter Reporter, params (String Domain, String Record)[] Records)
        {
            foreach (var (domain, record) in Records)
                Reporter.Dns.Answer("_dmarc." + domain, DNSResourceRecordTypes.TXT,
                                    new TXT(DNSServiceName.Parse("_dmarc." + domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), record));
        }

        private static async Task<XDocument> ReportOn(Reporter Reporter, DmarcEvaluation Evaluation)
            => Xml((await Reporter.Aggregate(Evaluation)).First());

        #endregion


        #region R-30: the report is the XML of RFC 9990

        [TestCase("v=DMARC1; p=reject",                 "bounce@policy.test", "policy.test", TestName = "An aggregate report is valid by the schema of RFC 9990: a message that passes")]
        [TestCase("v=DMARC1; p=reject",                 "bounce@bounces.unrelated.test", "", TestName = "An aggregate report is valid by the schema of RFC 9990: a message that fails")]
        [TestCase("v=DMARC1; p=none; sp=quarantine; adkim=s; aspf=s; fo=1", "bounce@policy.test", "esp.example", TestName = "An aggregate report is valid by the schema of RFC 9990: a policy with every tag")]
        [TestCase("v=DMARC1; p=reject",                 "",                   "policy.test", TestName = "An aggregate report is valid by the schema of RFC 9990: a null reverse-path")]
        [TestCase("v=DMARC1; p=reject; pct=0",          "bounce@bounces.unrelated.test", "", TestName = "An aggregate report is valid by the schema of RFC 9990: a record with a pct")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-30")]
        [Description("RFC 9990 §3.1.1: \"The format for these reports is defined in the XML Schema Definition (XSD) in Appendix A\", and \"If a document does not match the specified format, the document evaluator SHOULD discard the report\"; §3.1.1.1: the root element \"feedback\" has \"its XML namespace set to the DMARC namespace\"; §3.1.1.13: \"The only valid value for the \"scope\" element is \"mfrom\"\"")]
        public async Task An_aggregate_report_is_valid_by_the_schema_of_RFC_9990(String Record, String MailFrom, String SignedBy)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", Record + "; rua=mailto:dmarc@policy.test"));

            var report = await ReportOn(reporter, await Evaluate(reporter, MailFrom: MailFrom, SignedBy: SignedBy.Length > 0 ? [ SignedBy ] : []));

            Assert.That(Violations(report), Is.Empty, report.ToString());

        }


        [Test(Description = "RFC 9990 Appendix B: the \"Sample Report\" of the RFC - a guard for the validation: the schema has nothing against it, and something against one without its namespace, or with a pct")]
        [Property("Finding", "R-30")]
        public void The_sample_report_of_RFC_9990_is_valid()
        {

            const String sample = """
                                  <feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
                                    <version>1.0</version>
                                    <report_metadata>
                                      <org_name>Sample Reporter</org_name>
                                      <email>report_sender@example-reporter.com</email>
                                      <extra_contact_info>...</extra_contact_info>
                                      <report_id>3v98abbp8ya9n3va8yr8oa3ya</report_id>
                                      <date_range>
                                        <begin>302832000</begin>
                                        <end>302918399</end>
                                      </date_range>
                                      <generator>Example DMARC Aggregate Reporter v1.2</generator>
                                    </report_metadata>
                                    <policy_published>
                                      <domain>example.com</domain>
                                      <p>quarantine</p>
                                      <sp>none</sp>
                                      <np>none</np>
                                      <testing>n</testing>
                                      <discovery_method>treewalk</discovery_method>
                                    </policy_published>
                                    <record>
                                      <row>
                                        <source_ip>192.0.2.123</source_ip>
                                        <count>123</count>
                                        <policy_evaluated>
                                          <disposition>pass</disposition>
                                          <dkim>pass</dkim>
                                          <spf>fail</spf>
                                        </policy_evaluated>
                                      </row>
                                      <identifiers>
                                        <envelope_from>example.com</envelope_from>
                                        <header_from>example.com</header_from>
                                      </identifiers>
                                      <auth_results>
                                        <dkim>
                                          <domain>example.com</domain>
                                          <result>pass</result>
                                          <selector>abc123</selector>
                                        </dkim>
                                        <spf>
                                          <domain>example.com</domain>
                                          <result>fail</result>
                                        </spf>
                                      </auth_results>
                                    </record>
                                  </feedback>
                                  """;

            Assert.Multiple(() => {
                Assert.That(Violations(XDocument.Parse(sample)),                                                     Is.Empty);
                Assert.That(Violations(XDocument.Parse(sample.Replace($" xmlns=\"{DmarcNamespace}\"", ""))),         Is.Not.Empty);
                Assert.That(Violations(XDocument.Parse(sample.Replace("<testing>n", "<pct>100</pct><testing>n"))),   Is.Not.Empty);
            });

        }

        #endregion

        #region R-31: the policy one level weaker has its reason

        [TestCase("v=DMARC1; p=reject; t=y",      "quarantine", new[] { "policy_test_mode" }, Category = TestCategories.KnownIssue)]
        [TestCase("v=DMARC1; p=quarantine; t=y",  "none",       new[] { "policy_test_mode" }, Category = TestCategories.KnownIssue)]
        [TestCase("v=DMARC1; p=none; t=y",        "none",       new String[0])]
        [TestCase("v=DMARC1; p=quarantine",       "quarantine", new String[0])]
        [Property("Finding", "R-31")]
        [Description("RFC 9990 §3.1.1.9: \"If alignment fails and the policy applied does not match the DMARC Policy Domain's configured policy, the \"reason\" element MUST be included\"; §3.1.6: \"policy_test_mode\": \"The message was exempted from application of policy by the testing mode (\"t\" tag) in the DMARC Policy Record\" - t=y \"has no effect on any policy (\"p\", \"sp\", or \"np\") that is \"none\"\" (RFC 9989 §4.7)")]
        public async Task A_policy_in_test_mode_is_the_reason_of_the_disposition(String Record, String Disposition, String[] Reasons)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", Record + "; rua=mailto:dmarc@policy.test"));

            var report = await ReportOn(reporter, await Evaluate(reporter));

            Assert.Multiple(() => {
                Assert.That(Element(report, "record/row/policy_evaluated/disposition")?.Value,  Is.EqualTo(Disposition),  report.ToString());
                Assert.That(ReasonTypes(report),                                                Is.EqualTo(Reasons),      report.ToString());
            });

        }

        #endregion

        #region R-32: what the domain published, and that a message passed

        [TestCase("np",                "v=DMARC1; p=none; np=reject",  "reject")]
        [TestCase("testing",           "v=DMARC1; p=none; t=y",        "y")]
        [TestCase("testing",           "v=DMARC1; p=none",             "n")]
        [TestCase("discovery_method",  "v=DMARC1; p=none",             "treewalk")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-32")]
        [Description("RFC 9990 §3.1.1.5: policy_published has np, \"A Domain Owner Assessment Policy\", testing, \"The value of the \"t\" tag\", and discovery_method, \"psl\" or \"treewalk\" - each OPTIONAL; \"The elements from \"p\" and onwards contain the discovered or default value for the DMARC policy applied\". No requirement: without them the domain owner cannot see that its np= and t= were understood")]
        public async Task The_policy_published_has_the_tags_of_RFC_9989(String Name, String Record, String Value)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", Record + "; rua=mailto:dmarc@policy.test"));

            var report = await ReportOn(reporter, await Evaluate(reporter));

            Assert.That(Element(report, "policy_published/" + Name)?.Value, Is.EqualTo(Value), report.ToString());

        }


        [TestCase("reject",      "pass", Category = TestCategories.KnownIssue)]
        [TestCase("quarantine",  "pass", Category = TestCategories.KnownIssue)]
        [TestCase("none",        "none")]
        [Property("Finding", "R-32")]
        [Description("RFC 9990 Appendix A, ActionDispositionType: \"none\": \"No action taken\"; \"pass\": \"No action, passing DMARC w/enforcing policy\" - a message that passes DMARC under p=reject or p=quarantine")]
        public async Task The_disposition_of_a_message_that_passes_an_enforcing_policy_is_pass(String Policy, String Disposition)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", $"v=DMARC1; p={Policy}; rua=mailto:dmarc@policy.test"));

            var report = await ReportOn(reporter, await Evaluate(reporter, SignedBy: [ "policy.test" ]));

            Assert.That(Element(report, "record/row/policy_evaluated/dkim")?.Value,         Is.EqualTo("pass"),       report.ToString());
            Assert.That(Element(report, "record/row/policy_evaluated/disposition")?.Value,  Is.EqualTo(Disposition),  report.ToString());

        }


        [TestCase("v=DMARC1; p=none; fo=1",                              "0", Category = TestCategories.KnownIssue)]
        [TestCase("v=DMARC1; p=none; fo=1; ruf=mailto:ruf@policy.test",  "1")]
        [TestCase("v=DMARC1; p=none",                                    "0")]
        [Property("Finding", "R-32")]
        [Description("RFC 9989 §4.7, fo: \"This tag's content MUST be ignored if a \"ruf\" tag (below) is not also specified\", its default is \"0\"; RFC 9990 §3.1.1.5: \"Unspecified tags have their default values\"")]
        public async Task An_fo_without_a_ruf_is_the_default(String Record, String Fo)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", Record + "; rua=mailto:dmarc@policy.test"));

            var report = await ReportOn(reporter, await Evaluate(reporter));

            Assert.That(Element(report, "policy_published/fo")?.Value, Is.EqualTo(Fo), report.ToString());

        }

        #endregion

        #region R-33: a size behind a report address

        [TestCase("!10",   Category = TestCategories.KnownIssue)]
        [TestCase("!1k",   Category = TestCategories.KnownIssue, Description = "less than the message is")]
        [TestCase("!10m")]
        [TestCase("")]
        [Property("Finding", "R-33")]
        [Description("RFC 9989 §4.8, obs-dmarc-uri: \"Obsolete syntax, reporters should ignore the obs-dmarc-report-size if it is found in a DMARC Policy Record\", and Appendix C.4: \"the ability to specify a maximum report size in the DMARC URI has been removed\"; RFC 9990 §3.5: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\" - the report itself goes to the address")]
        public async Task A_size_behind_a_report_address_is_ignored(String Size)
        {

            using var reporter = new Reporter();

            // A hundred other sources, so that the report is no smaller than a kilobyte.
            for (var i = 0; i < 100; i++)
                reporter.Service.RecordInbound(Evaluation(Rua: $"mailto:dmarc@policy.test{Size}"),
                                               new IPAddress(SHA256.HashData([ (Byte) i ])[..16]));

            var queued = await reporter.Aggregate(Evaluation(Rua: $"mailto:dmarc@policy.test{Size}"));

            Assert.That(queued, Has.Count.EqualTo(1));
            Assert.That(() => Xml(queued[0]), Throws.Nothing, "the report itself: " + queued[0].MessageContent);

        }

        #endregion

        #region R-34: whose consent a report needs

        [TestCase("aggregate", Category = TestCategories.KnownIssue)]
        [TestCase("failure",   Category = TestCategories.KnownIssue)]
        [Property("Finding", "R-34")]
        [Description("RFC 9990 §4: when \"the Organizational Domain at which that record was discovered is not identical to the Organizational Domain of the host part\" of the report address, the consent of the destination MUST be verified, and \"Where the above algorithm fails to confirm that the external reporting was authorized by the Report Consumer, the URI MUST be ignored\"; RFC 9991 §5 has the same for ruf - two customers of a registry with psd=y are two Organizational Domains (RFC 9989 §4.10.2), and one sends its reports to the other")]
        public async Task A_report_to_another_customer_of_a_registry_needs_its_consent(String Kind)
        {

            using var without = new Reporter();
            using var with    = new Reporter();

            foreach (var reporter in new[] { without, with })
                Publish(reporter, ("registry.test", "v=DMARC1; p=none; psd=y"), ("one.registry.test", "v=DMARC1; p=none"));

            with.Authorize("one.registry.test", "two.registry.test");

            var refused   = await ReportsTo(without, Kind, "mailto:dmarc@two.registry.test", PolicyDomain: "one.registry.test");
            var accepted  = await ReportsTo(with,    Kind, "mailto:dmarc@two.registry.test", PolicyDomain: "one.registry.test");

            Assert.Multiple(() => {
                Assert.That(refused,   Is.Empty,                 "no consent was published");
                Assert.That(accepted,  Has.Count.EqualTo(1),     "with its consent");
            });

        }


        [TestCase("aggregate")]
        [TestCase("failure")]
        [Property("Finding", "R-34")]
        [Description("RFC 9990 §4 (a guard): a destination of the same Organizational Domain needs to consent to nothing - a name below the one record of both")]
        public async Task A_report_within_the_Organizational_Domain_needs_no_consent(String Kind)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", "v=DMARC1; p=none"));

            Assert.That(await ReportsTo(reporter, Kind, "mailto:dmarc@reports.policy.test"), Has.Count.EqualTo(1));

        }

        #endregion

        #region R-35: failure reports for a public suffix

        [TestCase("v=DMARC1; p=none; psd=y", 0, Category = TestCategories.KnownIssue)]
        [TestCase("v=DMARC1; p=none; psd=n", 1)]
        [TestCase("v=DMARC1; p=none",        1)]
        [Property("Finding", "R-35")]
        [Description("RFC 9991 §2: \"Report generators MUST NOT consider \"ruf\" tags in DMARC Policy Records that have a \"psd=y\" tag, unless there are specific agreements between the interested parties\" - the registry would get the messages of its customers")]
        public async Task The_ruf_of_a_public_suffix_gets_no_failure_report(String Record, Int32 Expected)
        {

            using var reporter = new Reporter();
            Publish(reporter, ("policy.test", Record + "; ruf=mailto:ruf@policy.test"));

            var evaluation = await Evaluate(reporter, From: "customer.policy.test");

            Assert.That(evaluation.PolicyDomain, Is.EqualTo("policy.test"));
            Assert.That(await FailureReport(reporter, evaluation), Has.Count.EqualTo(Expected));

        }

        #endregion

    }

}
