using System.Text;
using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPInterop.LinuxTools.Tests
{

    /// <summary>
    /// CPython's <c>email</c> package reads the messages Hermod writes: subjects, names and file names of
    /// anything that is awkward in a header field, and texts with every kind of line.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    public sealed class PythonEmailTests
    {

        private static readonly String[] Pieces = [
            "a", "Hello", "World", "Re:", "report", "Gr\u00FC\u00DFe", "\u65E5\u672C\u8A9E", "\U0001F600", "e\u0301", "\u05E9\u05DC\u05D5\u05DD",
            "\u041F\u0440\u0438\u0432\u0435\u0442", "=", "?", "=?", "?=", "_", "%20", "(", ")", "<", ">", "@", ",", ";", ":", "\\", "\"", ".", "..", "[", "]",
            "&", "#", "{", "}", "  ", " ", " ", " ", " ", "\u00A0", "averyveryverylongwordwithoutanyspaceinit", "Donaudampfschifffahrtsgesellschaftskapit\u00E4n", "-", "--", "=20", "=3D"
        ];

        private static String Any(Random Random, Int32 Most)
        {
            var text = String.Concat(Enumerable.Range(0, 1 + Random.Next(Most)).Select(_ => Pieces[Random.Next(Pieces.Length)])).Trim();
            return text.Length > 0 ? text : "x";
        }

        /// <summary>
        /// A message made at random, and what a reader has to find in it.
        /// </summary>
        private static String Made(Int32 Seed)
        {

            var random   = new Random(Seed);
            var subject  = Any(random, 30);
            var from     = Any(random, 8);
            var to       = Enumerable.Range(0, 1 + random.Next(4)).Select(_ => Any(random, 8)).ToArray();
            // What a reader takes for a path, for an encoded word or for quotes of the field.
            var file     = Any(random, 20).Replace('\\', '-').Replace("=?", "-").Replace('"', '-');
            var data     = new Byte[1 + random.Next(300)];
            var text     = String.Concat(Enumerable.Range(0, random.Next(12)).Select(_ => random.Next(6) switch {
                               0  => "",
                               1  => "From " + Any(random, 5),
                               2  => "."     + Any(random, 3),
                               3  => Any(random, 20) + " ",
                               _  => Any(random, 60)
                           } + "\r\n"));

            random.NextBytes(data);

            var builder  = new MimeMessageBuilder {
                               From     = new MailboxAddress(from, "from@example.com"),
                               Subject  = subject,
                               Body     = new MimeMultipart("mixed", [ new MimeTextPart(text), new MimeAttachment(data, "application/pdf", file) ])
                           };

            for (var i = 0; i < to.Length; i++)
                builder.To.Add(new MailboxAddress(to[i], $"to{i}@example.org"));

            return JsonSerializer.Serialize(new { seed = Seed, raw = Convert.ToBase64String(builder.ToBytes()), subject, from, to, file, text, data = Convert.ToBase64String(data) });

        }


        [Test(Description = "RFC 2047 §5, RFC 2231 §3 and §4, RFC 2045 §6.7, RFC 5322 §3.4: of 400 messages made at random, CPython reads the subject, the names of the sender and the recipients, the name of the file, the file and the text as they were given - and finds no defect, no line over 998 octets and no octet over 127")]
        public void Python_reads_what_Hermod_writes()
        {

            TestEnvironment.RequireWsl("python3");

            var path = Path.Combine(Path.GetTempPath(), $"smtp-interop-{Guid.NewGuid():N}.py");

            File.WriteAllText(path, $$""""
                import base64, email, email.policy, json, re
                from email.header import decode_header
                from email.utils  import getaddresses
                def text(s):
                    return ''.join(x.decode(c or 'latin-1') if isinstance(x, bytes) else x for x, c in decode_header(s)).strip()
                n = 0
                for line in r"""
                {{String.Join("\n", Enumerable.Range(0, 400).Select(Made))}}
                """.strip().split('\n'):
                    want = json.loads(line)
                    raw  = base64.b64decode(want['raw'])
                    new  = email.message_from_bytes(raw, policy=email.policy.default)
                    old  = email.message_from_bytes(raw)
                    name = lambda h: [text(n) for n, _ in getaddresses([re.sub(r'\r?\n', '', old[h])])]
                    body, file = new.iter_parts()
                    got  = { 'subject': str(new['subject']), 'from': name('from')[0], 'to': name('to'), 'file': file.get_filename(),
                             'data': base64.b64encode(file.get_content()).decode(), 'text': body.get_content().replace('\r\n', '\n').replace('\n', '\r\n') }
                    for key in got:
                        if got[key] != want[key]:
                            print(want['seed'], key, ascii(want[key])[-300:], ascii(got[key])[-300:])
                    if any(part.defects for part in new.walk()) or max(map(len, raw.split(b'\r\n'))) > 998 or any(c > 127 for c in raw) or b'\n' in raw.replace(b'\r\n', b''):
                        print(want['seed'], 'form')
                    n += 1
                print(n, 'read')
                """".Replace("\r\n", "\n"), new UTF8Encoding(false));

            try
            {
                // -I: without it Python searches the folder of the script, which is the one for temporary files, at every import.
                var result = Wsl.Run($"python3 -I '{Wsl.ToWslPath(path)}'", TimeSpan.FromSeconds(60));
                Assert.That(result.StdOut.Trim(), Is.EqualTo("400 read"), result.ToString());
            }
            finally
            {
                File.Delete(path);
            }

        }

    }

}
