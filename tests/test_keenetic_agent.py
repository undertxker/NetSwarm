import unittest
from unittest.mock import Mock

from dashboard.keenetic_agent import plan_request, read_info, update_description


def version(description, model="KN-1810"):
    return f"release: 4.0.6\nvendor: Keenetic\nhw_id: {model}\ndevice: Ultra\ndescription: {description}\n"


class KeeneticAssistantTests(unittest.TestCase):
    def test_plan_copies_literal_description_and_rejects_unexpected_value(self):
        model = Mock()
        model.complete.return_value = {"action": "set_description", "description": "Lab-Router"}
        self.assertEqual(plan_request(model, "Задай описание Lab-Router")["action"], "set_description")
        self.assertEqual(plan_request(model, "Задай описание Lab-A")["action"], "unsupported")
        model.complete.return_value = {"action": "set_description", "description": 'Lab"\nexit'}
        self.assertEqual(plan_request(model, 'Задай описание Lab"\nexit')["action"], "unsupported")

    def test_read_rejects_non_keenetic_cli(self):
        session = Mock()
        session.command.return_value = version("Office", model="OTHER-ROUTER")
        with self.assertRaisesRegex(ValueError, "не подтвердил модель"):
            read_info(session)

    def test_update_requires_current_description_and_verifies_before_saving(self):
        session = Mock()
        session.command.side_effect = [version("Previous"), "Done", version("Lab-Router"),
                                       "Core::ConfigurationSaver: Saving configuration..."]
        result = update_description(session, "Previous", "Lab-Router")
        self.assertTrue(result["changed"])
        self.assertEqual(result["model"], "KN-1810")
        self.assertEqual(result["description"], "Lab-Router")
        self.assertEqual([call.args[0] for call in session.command.call_args_list],
                         ["show version", 'system description "Lab-Router"', "show version", "system configuration save"])

    def test_unexpected_state_does_not_write_or_save(self):
        session = Mock()
        session.command.return_value = version("Changed before confirmation")
        with self.assertRaisesRegex(ValueError, "изменилось после чтения"):
            update_description(session, "Previous", "Lab-Router")
        session.command.assert_called_once_with("show version", 6)

        session = Mock()
        session.command.side_effect = [version("Previous"), "Done", version("Previous")]
        with self.assertRaisesRegex(ValueError, "не подтвердил новое описание"):
            update_description(session, "Previous", "Lab-Router")
        self.assertNotIn("system configuration save", [call.args[0] for call in session.command.call_args_list])
