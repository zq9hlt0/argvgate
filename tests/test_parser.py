import unittest

from argvgate.shellparse import parse


def argvs(cmd, env=None):
    p = parse(cmd, env or {"HOME": "/home/u", "PWD": "/work"})
    return [[w.text for w in c.argv] for c in p.commands], p


class ParserTests(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(argvs("cat .env")[0], [["cat", ".env"]])

    def test_quotes_join(self):
        self.assertEqual(argvs("c''at \".e\"'nv'")[0], [["cat", ".env"]])

    def test_backslash_command(self):
        self.assertEqual(argvs("\\cat x")[0], [["cat", "x"]])

    def test_ansi_c_quotes(self):
        self.assertEqual(argvs("cat $'\\x2e\\x65nv'")[0], [["cat", ".env"]])
        self.assertEqual(argvs("cat $'\\056env'")[0], [["cat", ".env"]])

    def test_lists_and_pipes(self):
        cmds, _ = argvs("a && b || c; d | e & f\ng")
        self.assertEqual([c[0] for c in cmds], list("abcdefg"))

    def test_pipe_flags(self):
        _, p = argvs("a | b | c")
        self.assertEqual([(c.piped_from, c.piped_to) for c in p.commands], [(False, True), (True, True), (True, False)])

    def test_command_substitution_extracted(self):
        cmds, _ = argvs("echo $(cat a) `cat b` \"$(cat c)\"")
        self.assertEqual(sorted(c[1] for c in cmds if c[0] == "cat"), ["a", "b", "c"])

    def test_substitution_makes_word_dynamic(self):
        _, p = argvs("echo $(cat a)")
        self.assertTrue(p.commands[-1].argv[1].dynamic)

    def test_known_variables_resolve(self):
        cmds, _ = argvs("cat $HOME/x ${PWD}/y ~/z")
        self.assertEqual(cmds, [["cat", "/home/u/x", "/work/y", "/home/u/z"]])

    def test_unknown_variable_is_dynamic(self):
        _, p = argvs("cat $FOO")
        self.assertTrue(p.commands[0].argv[1].dynamic)

    def test_single_quotes_block_expansion(self):
        cmds, p = argvs("echo '$(cat a)' '$HOME'")
        self.assertEqual(cmds, [["echo", "$(cat a)", "$HOME"]])
        self.assertFalse(p.commands[0].argv[1].dynamic)

    def test_redirections(self):
        _, p = argvs("cat < in > out 2>> err 2>&1 &> both")
        got = [(r.op, r.target.text) for r in p.commands[0].redirects]
        self.assertEqual(got, [("<", "in"), (">", "out"), (">>", "err"), ("&>", "both")])

    def test_fd_duplication_is_not_a_file(self):
        _, p = argvs("cmd 2>&1 >&2")
        self.assertEqual(p.commands[0].redirects, [])

    def test_process_substitution(self):
        cmds, _ = argvs("diff <(cat a) <(cat b)")
        self.assertIn(["cat", "a"], cmds)
        self.assertIn(["cat", "b"], cmds)

    def test_heredoc_body_is_data(self):
        cmds, _ = argvs("cat <<'X'\nrm -rf /\nX\nls")
        self.assertEqual([c[0] for c in cmds], ["cat", "ls"])

    def test_unquoted_heredoc_runs_substitutions(self):
        cmds, _ = argvs("cat <<X\n$(id)\nX\n")
        self.assertIn(["id"], cmds)

    def test_quoted_heredoc_does_not(self):
        cmds, _ = argvs("cat <<'X'\n$(id)\nX\n")
        self.assertNotIn(["id"], cmds)

    def test_comment_ignored(self):
        self.assertEqual(argvs("ls # rm -rf /")[0], [["ls"]])
        self.assertEqual(argvs("echo a#b")[0], [["echo", "a#b"]])

    def test_assignments_are_not_the_command(self):
        cmds, p = argvs("A=1 B=2 make")
        self.assertEqual(cmds, [["make"]])
        self.assertEqual([a[0] for a in p.commands[0].assigns], ["A", "B"])

    def test_reserved_words_stripped(self):
        cmds, _ = argvs("if true; then cat a; fi")
        self.assertEqual([c[0] for c in cmds], ["true", "cat"])

    def test_for_list_kept(self):
        cmds, _ = argvs("for f in .env b; do cat $f; done")
        self.assertIn(["for-list", ".env", "b"], cmds)

    def test_unterminated_quote_is_opaque(self):
        cmds, p = argvs("echo 'abc")
        self.assertEqual(cmds, [])
        self.assertEqual(p.opaque[0][0], "unparsed")

    def test_subshell_and_group(self):
        cmds, _ = argvs("(cat a); { cat b; }")
        self.assertEqual(cmds, [["cat", "a"], ["cat", "b"]])

    def test_line_continuation(self):
        self.assertEqual(argvs("cat \\\n.env")[0], [["cat", ".env"]])

    def test_glob_flag(self):
        _, p = argvs("cat .e* 'a*'")
        self.assertTrue(p.commands[0].argv[1].glob)
        self.assertFalse(p.commands[0].argv[2].glob)


if __name__ == "__main__":
    unittest.main()
