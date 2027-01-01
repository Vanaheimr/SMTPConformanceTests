using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// Encoded words in the B encoding as some senders write them: RFC 2047 §4.1 has "The "B"
    /// encoding is identical to the "BASE64" encoding defined by RFC 2045", and a part in that
    /// encoding is read by Hermod whatever the last bits of it are. RFC 4648 §3.5 leaves it to the
    /// decoder whether it takes data whose pad bits are not zero - no requirement.
    /// </summary>
    [TestFixture]
    public sealed class EncodedWordBase64Tests
    {

        [TestCase("=?utf-8?B?RGVsaXZlcnkgZmFpbHVyZSBub3RpZmljYXRpb25=?=", "Delivery failure notification", TestName = "A subject in base64 whose pad bits are not zero is read: one octet of padding",  Category = TestCategories.KnownIssue)]
        [TestCase("=?utf-8?B?TWFpbB==?=",                                   "Mail",                         TestName = "A subject in base64 whose pad bits are not zero is read: two octets of padding", Category = TestCategories.KnownIssue)]
        [Property("Finding", "E-94")]
        [Description("RFC 2047 §4.1: \"The \"B\" encoding is identical to the \"BASE64\" encoding defined by RFC 2045\"; RFC 4648 §3.5: \"decoders MAY chose to reject an encoding if the pad bits have not been set to zero\" - no requirement; the first subject is that of a report a mail server sent")]
        public void A_base64_word_a_part_in_base64_would_be_read_as_is_read(String Subject, String Text)
            => Assert.That(EncodedWords.Decode(Subject), Is.EqualTo(Text));


        [TestCase("=?utf-8?B?TWFpbA==?=", "Mail",                TestName = "A subject in base64 is read")]
        [TestCase("=?utf-8?B?TWFpbA?=",   "Mail",                TestName = "A subject in base64 without its padding is read")]
        [TestCase("=?utf-8?B?TWFpb?=",    "=?utf-8?B?TWFpb?=",   TestName = "A subject in base64 that ends in the middle of an octet stays as it is")]
        [Property("Finding", "E-94")]
        [Description("RFC 2047 §6.3: \"A mail reader need not attempt to display the text associated with an 'encoded-word' that is incorrectly formed\", and one \"which encodes a non-integral number of characters or octets is incorrectly formed\"; guards for E-94")]
        public void What_is_read_already_stays(String Subject, String Text)
            => Assert.That(EncodedWords.Decode(Subject), Is.EqualTo(Text));


        [Test(Description = "RFC 2045 §6.8: the same octets as a part in base64 - a guard for E-94")]
        [Property("Finding", "E-94")]
        public void A_part_in_base64_whose_pad_bits_are_not_zero_is_read()
            => Assert.That(TransferEncodings.DecodeBase64("TWFpbB=="u8.ToArray()), Is.EqualTo("Mail"u8.ToArray()));

    }

}
