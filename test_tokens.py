import unittest

import repo_shield

SAMPLE = {
 "GitLab token": "glpat-" + "a1B2" * 5,
 "Discord webhook": "discord.com/api/webhooks/123456789012345678/" + "a1B2" * 17,
 "SendGrid key": "SG." + "a1B2c3" * 3 + "a1B2" + "." + "a1B2c3D4e" * 4 + "a1B2c3D",
 "PyPI token": "pypi-AgE" + "a1B2" * 15,
 "Shopify token": "shpat_" + "0123456789abcdef" * 2,
 "DigitalOcean token": "dop_v1_" + "0123456789abcdef" * 4,
 "Hugging Face token": "hf_" + "a1B2" * 9,
 "Telegram bot token": "123456789:AA" + "a1B2c" * 6 + "a1B",
}

NAMES = { 'GitLab token': 'gitlab-token', 'Discord webhook': 'discord-webhook', 'SendGrid key': 'sendgrid-key', 'PyPI token': 'pypi-token', 'Shopify token': 'shopify-token', 'DigitalOcean token': 'digitalocean-token', 'Hugging Face token': 'huggingface-token', 'Telegram bot token': 'telegram-bot-token' }


class TokenTests(unittest.TestCase):
    def test_each_kind_of_token_is_named(self):
        for name, sample in SAMPLE.items():
            found = [rule for rule, pattern in repo_shield.SECRET_RULES if pattern.search("x = " + sample)]
            self.assertIn(NAMES[name], found, name)

    def test_ordinary_text_is_not_a_token(self):
        for text in ("hf_hub_download", "SG.value.other", "10:30:00", "do_v1_config"):
            self.assertEqual([r for r, p in repo_shield.SECRET_RULES if p.search(text)], [], text)
