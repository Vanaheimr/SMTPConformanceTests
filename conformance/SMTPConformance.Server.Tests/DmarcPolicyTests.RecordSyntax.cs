using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A tag of the DMARC record whose value is outside its syntax (RFC 7489 §6.3, §6.4): "Syntax
    /// errors in the remainder of the record SHOULD be discarded in favor of default values (if any)
    /// or ignored outright".
    /// </summary>
    public sealed partial class DmarcPolicyTests
    {

        #region V-42: a pct= outside its syntax

        // RFC 7489 §6.3: "pct:  (plain-text integer between 0 and 100, inclusive; OPTIONAL; default is
        // 100)"; §6.4: dmarc-percent = "pct" *WSP "=" *WSP 1*3DIGIT - no sign. §6.3: "Syntax errors in
        // the remainder of the record SHOULD be discarded in favor of default values (if any) or ignored
        // outright": the default, 100 - the policy is applied to every message that fails.

        [TestCase("-1",   TestName = "A pct with a sign is no percentage: p=reject rejects (pct=-1)")]
        [TestCase("-100", TestName = "A pct with a sign is no percentage: p=reject rejects (pct=-100)")]
        [TestCase("+0",   TestName = "A pct with a sign is no percentage: p=reject rejects (pct=+0)")]
        [Property("Finding", "V-42")]
        [Description("RFC 7489 §6.4: dmarc-percent = \"pct\" *WSP \"=\" *WSP 1*3DIGIT; §6.3: \"Syntax errors in the remainder of the record SHOULD be discarded in favor of default values (if any) or ignored outright\" - pct's default is 100: a failing message under p=reject is rejected")]
        public async Task A_pct_outside_its_syntax_leaves_the_policy_applied_to_every_message(String Pct)
        {

            var result = await Verify(Dmarc((Author, $"v=DMARC1; p=reject; pct={Pct}")), Message());

            Assume.That(result.Dmarc, Is.EqualTo(DmarcResult.Fail), Explain(result));

            Assert.Multiple(() => {
                Assert.That(result.DmarcDetail?.Disposition,  Is.EqualTo(DmarcDisposition.Reject),  Explain(result));
                Assert.That(result.DmarcDetail?.Percent,      Is.EqualTo(100),                       Explain(result));
            });

        }


        [TestCase("abc", DmarcDisposition.Reject,     TestName = "A pct is read as RFC 7489 writes it: pct=abc, no number, p=reject rejects")]
        [TestCase("150", DmarcDisposition.Reject,     TestName = "A pct is read as RFC 7489 writes it: pct=150, over 100, p=reject rejects")]
        [TestCase("0",   DmarcDisposition.Quarantine, TestName = "A pct is read as RFC 7489 writes it: pct=0, no message sampled, p=reject quarantines")]
        [Property("Finding", "V-42")]
        [Description("RFC 7489 §6.3, §6.6.4 (a guard): pct=0 samples no message - under p=reject the failing one is quarantined; a pct that is no number, or over 100, is the default, 100")]
        public async Task A_pct_is_read_as_RFC_7489_writes_it(String Pct, DmarcDisposition Expected)
        {

            var result = await Verify(Dmarc((Author, $"v=DMARC1; p=reject; pct={Pct}")), Message());

            Assume.That(result.Dmarc, Is.EqualTo(DmarcResult.Fail), Explain(result));

            Assert.That(result.DmarcDetail?.Disposition, Is.EqualTo(Expected), Explain(result));

        }

        #endregion

    }

}
