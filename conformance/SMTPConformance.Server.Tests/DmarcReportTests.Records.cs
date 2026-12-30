using System.Xml.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What a record of the aggregate report says of its messages (RFC 7489 §7.2, Appendix C): the
    /// DKIM signatures evaluated, and why the disposition is not the policy published. The
    /// evaluations are those the server makes: of a message whose signatures fail, the DKIM domain
    /// of a passing signature is none, and every signature is among DkimSignatures.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        #region Setup

        /// <summary>
        /// A message from policy.test that passed DMARC on aligned SPF, with the DKIM signatures given.
        /// </summary>
        private static DmarcEvaluation Signed(params DkimSignatureOutcome[] Signatures)
        {

            var passing = Signatures.FirstOrDefault(signature => signature.Result == DkimResult.Pass);

            return new ("policy.test", "policy.test", "reject", null, "reject", 100, false, false, "mailto:dmarc@policy.test", null, null,
                        SPFResult.Pass, "policy.test", true,
                        passing is not null ? DkimResult.Pass : Signatures.Length > 0 ? Signatures[0].Result : DkimResult.None,
                        passing?.Domain,
                        passing?.Domain == "policy.test",
                        DmarcResult.Pass, DmarcDisposition.None,
                        EnvelopeFromDomain: "policy.test",
                        DkimSignatures:     Signatures);

        }

        /// <summary>
        /// The domain and the result of each dkim element of the record's auth_results.
        /// </summary>
        private static String[] DkimResults(XDocument Report)
            => [ .. Element(Report, "record/auth_results")?.Elements().Where(element => element.Name.LocalName == "dkim").
                         Select(dkim => $"{dkim.Elements().FirstOrDefault(e => e.Name.LocalName == "domain")?.Value}: " +
                                        $"{dkim.Elements().FirstOrDefault(e => e.Name.LocalName == "result")?.Value}") ?? [] ];

        /// <summary>
        /// A message from policy.test that failed DMARC under the policy and pct given, with the
        /// disposition the server applied to it.
        /// </summary>
        private static DmarcEvaluation Failed(String Policy, Int32 Pct, String Applied)

            => new ("policy.test", "policy.test", Policy, null, Applied, Pct, false, false, "mailto:dmarc@policy.test", null, null,
                    SPFResult.Fail, "policy.test", false, DkimResult.None, null, false,
                    DmarcResult.Fail,
                    Applied switch { "reject" => DmarcDisposition.Reject, "quarantine" => DmarcDisposition.Quarantine, _ => DmarcDisposition.None },
                    EnvelopeFromDomain: "policy.test");

        private static String[] ReasonTypes(XDocument Report)
            => [ .. Element(Report, "record/row/policy_evaluated")?.Elements().Where(element => element.Name.LocalName == "reason").
                         Select(reason => reason.Elements().FirstOrDefault(e => e.Name.LocalName == "type")?.Value ?? "") ?? [] ];

        #endregion


        #region R-17: every DKIM signature evaluated, with its result

        // RFC 7489 §7.2: "The report SHOULD include the following data:" - among them "The identifier
        // evaluated by DKIM and the DKIM result, if any". Appendix C: AuthResultType has dkim
        // minOccurs="0" maxOccurs="unbounded" - "There may be no DKIM signatures, or multiple DKIM
        // signatures" -, DKIMAuthResultType its domain, "The "d=" parameter in the signature", and its
        // result, DKIMResultType: none, pass, fail, policy, neutral, temperror, permerror.

        public static IEnumerable<TestCaseData> SignaturesEvaluated()
        {

            TestCaseData Case(String Name, DkimSignatureOutcome[] Signatures, String[] Expected)
                => new TestCaseData(Signatures, Expected).SetName($"A record has a dkim result for every signature evaluated: {Name}")
                                                         .SetProperty("Finding", "R-17");

            yield return Case("one signature, which fails",
                              [ new ("policy.test", null, "s1", DkimResult.Fail) ],
                              [ "policy.test: fail" ]);

            yield return Case("the author's signature fails, another one passes",
                              [ new ("policy.test", null, "s1", DkimResult.Fail), new ("esp.example", null, "s2", DkimResult.Pass) ],
                              [ "policy.test: fail", "esp.example: pass" ]);

            yield return Case("two signatures, both pass",
                              [ new ("policy.test", null, "s1", DkimResult.Pass), new ("esp.example", null, "s2", DkimResult.Pass) ],
                              [ "policy.test: pass", "esp.example: pass" ]);

            yield return Case("one signature, whose key could not be had",
                              [ new ("policy.test", null, "s1", DkimResult.TempError) ],
                              [ "policy.test: temperror" ]);

        }

        [TestCaseSource(nameof(SignaturesEvaluated))]
        [Description("RFC 7489 §7.2: the report SHOULD include \"The identifier evaluated by DKIM and the DKIM result, if any\"; Appendix C: dkim maxOccurs=\"unbounded\", \"There may be no DKIM signatures, or multiple DKIM signatures\" - one dkim element for every signature, its d= and its result")]
        public async Task A_record_has_a_dkim_result_for_every_signature_evaluated(DkimSignatureOutcome[] Signatures, String[] Expected)
        {

            using var reporter = new Reporter();

            var report = Xml((await reporter.Aggregate(Signed(Signatures))).Single());

            Assert.That(DkimResults(report), Is.EquivalentTo(Expected), report.ToString());

        }


        [Test(Description = "RFC 7489 §7.2, Appendix C (a guard): one signature, which passes - one dkim element, its d= and pass")]
        [Property("Finding", "R-17")]
        public async Task A_record_of_one_passing_signature_has_its_dkim_result()
        {

            using var reporter = new Reporter();

            var report = Xml((await reporter.Aggregate(Signed(new DkimSignatureOutcome("policy.test", null, "s1", DkimResult.Pass)))).Single());

            Assert.That(DkimResults(report), Is.EqualTo(new[] { "policy.test: pass" }), report.ToString());

        }


        [Test(Description = "RFC 7489 Appendix C (a guard): dkim minOccurs=\"0\" - a message without a signature has no dkim element")]
        [Property("Finding", "R-17")]
        public async Task A_record_of_an_unsigned_message_has_no_dkim_result()
        {

            using var reporter = new Reporter();

            var report = Xml((await reporter.Aggregate(Signed())).Single());

            Assert.That(DkimResults(report), Is.Empty, report.ToString());

        }

        #endregion

        #region R-18: a disposition the pct= sampled out says so

        // RFC 7489 §6.6.4: of a message not subject to the "reject" policy (due to the "pct" tag),
        // "the Mail Receiver SHOULD treat the email as though the "quarantine" policy applies"; of
        // one not subject to "quarantine", the receiver applies its local classification. §7.2: the
        // report SHOULD include "The policy requested by the Domain Owner and the policy actually
        // applied (if different)". Appendix C: PolicyEvaluatedType has reason, of PolicyOverrideType -
        // "sampled_out: The message was exempted from application of policy by the "pct" setting in the
        // DMARC policy record".

        public static IEnumerable<TestCaseData> SampledOut()
        {

            TestCaseData Case(String Policy, String Applied)
                => new TestCaseData(Policy, Applied).SetName($"A disposition the pct sampled out has the reason sampled_out: p={Policy}, {Applied} applied")
                                                    .SetProperty("Finding", "R-18");

            yield return Case("reject",     "quarantine");
            yield return Case("quarantine", "none");

        }

        [TestCaseSource(nameof(SampledOut))]
        [Description("RFC 7489 Appendix C: PolicyOverrideType \"sampled_out: The message was exempted from application of policy by the \\\"pct\\\" setting in the DMARC policy record\"; §7.2: the report SHOULD include the policy requested and \"the policy actually applied (if different)\" - a failing message pct=0 exempted: reason sampled_out")]
        public async Task A_disposition_the_pct_sampled_out_has_the_reason_sampled_out(String Policy, String Applied)
        {

            using var reporter = new Reporter();

            var report = Xml((await reporter.Aggregate(Failed(Policy, 0, Applied))).Single());

            Assume.That(Element(report, "record/row/policy_evaluated/disposition")?.Value, Is.EqualTo(Applied), report.ToString());
            Assert.That(ReasonTypes(report), Is.EqualTo(new[] { "sampled_out" }), report.ToString());

        }


        [Test(Description = "RFC 7489 Appendix C (a guard): reason minOccurs=\"0\" - a failing message under p=reject, pct=100, rejected as the policy asks, has no reason")]
        [Property("Finding", "R-18")]
        public async Task A_disposition_as_the_policy_asks_has_no_reason()
        {

            using var reporter = new Reporter();

            var report = Xml((await reporter.Aggregate(Failed("reject", 100, "reject"))).Single());

            Assume.That(Element(report, "record/row/policy_evaluated/disposition")?.Value, Is.EqualTo("reject"), report.ToString());
            Assert.That(ReasonTypes(report), Is.Empty, report.ToString());

        }

        #endregion

    }

}
