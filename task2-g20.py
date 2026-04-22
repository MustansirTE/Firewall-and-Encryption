import json # used for reading/writing json
import ipaddress as ip # used for validating ip
import sys # used for command line arguments

# ----------------------------------------------------------------------------------
# Helper functions

# Helper to shift rules after deletion so rule numbers are consecutive
def shift_rule(rules_list):
    # Sort keys numerically and reassign rule numbers consecutively starting from 1
    sorted_keys = sorted(rules_list.keys(), key=int)
    new_rules = {} 

    # for each sorted key, we reassign to a new consecutive key
    for i in range(len(sorted_keys)):
        new_rules[str(i + 1)] = rules_list[sorted_keys[i]]
    return new_rules

# Helper to match address (single or range)
def addr_match(rule_addr, query_addr):

    # If no address filter, always match
    if query_addr is None:
        return True
    if not rule_addr:
        return False
    # rule_addr is a list, query_addr is a string
    return query_addr in rule_addr


# ----------------------------------------------------------------------------------
# JSON functions

def load_json(file_path='rules.json'):

    # Load the exisiting rules from the json file, else return empty dict if error
    try:
        with open(file_path, 'r') as file:
            data = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {}
    return data

def save_json(file_path, data):

    # Save the rules to the json file
    with open(file_path, 'w') as file:
        json.dump(data, file, indent=4)

# ----------------------------------------------------------------------------------
# rules

# ADD rule function --------------------------
'''
This function adds a new firewall rule to the rules.json file. It starts by checking conflicts in the exisitng rules to ensure that the new rule does not overlap with any existing rules. If we find a conflicting rule, we print an error message and exit the function. 
We then check if a conflictiong rule number exists, if so we shift all rules down to make space for a new rule. Finally we add the new rule to the rule list and save the updated list to the json.file

Params:
- rule_num (int): The rule number to add the new rule at (default is 1)
- direction (str): The direction of the rule, can pass either -in, -out, or neither (then default is "both")
- addr (str): The IP address or range to add to the rule
'''
def add_rule(rule_num = 1, direction = "both", addr=None):
    rule_num = str(rule_num) # Convert to string for dict key
    rules_list = load_json('rules.json') # Load the existing rules

    # if direction is both, we need to test conflicts for both directions
    # Since they are stored as a list in the JSON file this temoporary conversion is needed for comparision
    if direction == "both":
        test_direction = ["in", "out"]
    else:
        test_direction = [direction]

    # Check for rule conflicts
    for rules in rules_list:
        rule_details = rules_list[rules] # Get rule dictionaries
        existing_address = rule_details.get("address", [])[0] # Get the address of current rule
        
        if len(rule_details.get("direction", [])) == 2:
            print_direction  = "-in|-out"
        else:
            print_direction = "-" + rule_details.get("direction", [])[0]
        
        # If the new rule being added and the existing address are both address ranges the rule conflict validation occurs 
        if "-" in addr and "-" in existing_address:
            addr_range = addr.split("-")
            existing_range = existing_address.split("-")
            range_start, range_end = ip.ip_address(existing_range[0]), ip.ip_address(existing_range[1])
            new_start, new_end = ip.ip_address(addr_range[0]), ip.ip_address(addr_range[1])
            # If the beginning, ending and direction values are the same for borh rules, A rule conflict occurs
            if new_start == range_start and new_end == range_end and rule_details.get("direction", []) == test_direction:
                print("Rule conflict - Address range is already a existing rule")
                print(f"Rule {rules}: Address: {existing_address}, Direction: {print_direction}")
                return
        else:
            # If the existing rule is an address range, then the address is validated to check if it doesent fall within the range, given the direction of both are the same 
            if "-" in existing_address:
                existing_range = existing_address.split("-")
                range_start, address, range_end = ip.ip_address(existing_range[0]), ip.ip_address(addr), ip.ip_address(existing_range[1])
                # If the rule number of the range is lower a conflict occurs and the new rule is not added since the new rule would never be accessed
                if rules < rule_num and range_start <= address <= range_end and rule_details.get("direction", []) == test_direction:
                    print("Rule conflict - Address within range of existing rule and lower priority (Rule will never be accessed)")
                    print(f"Rule {rules}: Address: {existing_address}, Direction: {print_direction}")
                    return
                    # Else if the new rule number is lower it is added but a warning is given
                elif rule_num < rules and range_start <= address <= range_end:
                    print(f"Warning:  Potential rule conflict with Rule {rules}")
                    print(f"Given address {addr} falls within existing range {existing_range[0]}-{existing_range[1]}")

            else:
                # If the existing address is already a rule it is always a conflict
                if addr in rule_details.get("address", []) and rule_details.get("direction", []) == test_direction:
                    print("Rule conflict - Rule already exists")
                    print(f"Rule {rules}: Address: {existing_address}, Direction: {print_direction}")
                    return
            
    # Check if rule number exists, if so shift all rules down to make space
    if rule_num in rules_list:
        new_rule_num = rule_num
        while new_rule_num in rules_list:
            new_rule_num = str(int(new_rule_num) + 1)
        for i in range(int(new_rule_num)-1, int(rule_num)-1,-1):
            rules_list[str(i+1)] = rules_list.pop(str(i))

    # Store ['in', 'out'] if direction is 'both', else store the single direction
    if direction == "both":
        rules_list[rule_num] = {"address": [addr], "direction": ["in", "out"]} # Changed here
    else:
        rules_list[rule_num] = {"address": [addr], "direction": [direction]}
    save_json('rules.json', rules_list)

    if direction == "both":
        print(f"Rule {rule_num}: Address: {addr}, Direction: -in|-out")
    else:
        print(f"Rule {rule_num}: Address: {addr}, Direction: {'-' + direction}")
    print("Rule Added Successfully")

# DELETE rule function --------------------------
'''
This function deletes a firewall rule depending from the speific direction, or the whole rule if no direction is specified. We first check if the rule number exists, if not we print an error message and exit the function. We then check if a direction is specified, if no direction, we delete the rule entirely, else if a direction is specified and exists in the ruleset, we remove it from the rule, and if no directions are left in the rule after removal, we just delete the rule entirely. Finally we save the updated rules list to the json file.

Params:
- rule_num (int): The rule number to delete from
- direction (str): The direction to delete from the rule, can pass either -in, -out, or neither (then deletes the whole rule)
'''
def delete_rule(rule_num=None, direction=None):
    rules_list = load_json('rules.json') # load existing rules
    rule_key = str(rule_num) # Convert to string for dict key

    # Check if rule number is provided
    if rule_key is None:
        print("Error: Rule number must be specified for deletion.")
        return

    # Check if rule exists
    if rule_key not in rules_list:
        print(f"Error: Rule {rule_key} does not exist.")
        return

    rule = rules_list[rule_key] # Get the specific rule from the rules list
    directions = rule.get("direction", []) # Get the directions of the rule 

    # If no direction specified, remove the whole rule
    if direction is None:
        del rules_list[rule_key]
        rules_list = shift_rule(rules_list) # Shift rules using helper function to keep them consecutive
        save_json('rules.json', rules_list) # Save updated rules list
        print(f"Rule {rule_key} removed successfully.")
        return

    # If direction specified, check if it exists in rule
    if direction not in directions:
        print(f"Error: Direction '{direction}' not found in rule {rule_key}.")
        return

    # Remove the direction
    directions.remove(direction)
    # If no directions left, remove the whole rule
    if not directions:
        del rules_list[rule_key]
        rules_list = shift_rule(rules_list) # Shift rules using helper function to keep them consecutive
        save_json('rules.json', rules_list) # Save updated rules list
        print(f"Rule {rule_key} removed successfully (no directions left).")
        return
    
    # Otherwise update the rule with remaining directions
    rule["direction"] = directions
    rules_list[rule_key] = rule 
    save_json('rules.json', rules_list)
    print(f"Direction '{direction}' removed from rule {rule_key}.")

# LIST rule function --------------------------
'''
Ths function just displays the rules based on specific filters. If a rule number is specified, we only show that rule if it matches the other filters. Else we just list all rules matching the filters. If no rules match the filters, we print a message indicating no matches were found.

Params:
- rule_num (int): The rule number to filter by (optional)
- direction (str): The direction to filter by, can pass either -in, -out, or neither (then no direction filter) (optional)
- addr (str): The IP address or range to filter by (optional)
'''
def list_rules(rule_num=None, direction=None, addr=None):

    rules_list = load_json('rules.json') # load existing rules
    found = False # initialize found flag

    # If rule_num specified, only show that rule if it matches other filters
    if rule_num is not None:
        rule_key = str(rule_num)
        rule = rules_list.get(rule_key)
        
        if len(rule.get("direction", [])) == 2:
            p_direction = "-in|-out"
        else:
            p_direction = "-" + rule.get("direction",[])[0]
            
        if not rule:
            print(f"Rule {rule_key} does not exist.")
            return
        if (direction is None or direction in rule.get("direction", [])) and addr_match(rule.get("address", []), addr):
            print(f"Rule {rule_key}: Address: {rule.get('address', [])[0]}, Direction: {p_direction}")
            found = True
        else:
            print(f"No matching rule found for the specified parameters.")
        return

    # Otherwise, list all rules matching filters
    for key in sorted(rules_list, key=int):
        rule = rules_list[key]
        
        directions = rule.get("direction", [])
        if len(directions) == 2:
            print_direction = "-in|-out"
        else:
            print_direction = "-" + directions[0]
        addresses = rule.get("address", [])

        # Direction filter
        if direction is not None:
            # Accept rules with the specified direction
            if direction not in directions:
                continue
        # Address filter
        if addr is not None and addr not in addresses:
            continue
        print(f"Rule {key}: Address: {addresses[0]}, Direction: {print_direction}")
        found = True
    if not found:
        print("No matching rules found.")

# ----------------------------------------------------------------------------------
# Command line interface

def main():
    open('rules.json', 'a')

    arguments = sys.argv[1:]

    if not arguments:
        print('''
        Welcome to Rule-Master User Guide!
        This script allows you to manage firewall rules through command line arguments.
        
        Parameters:
              - [rule] (int): The rule number to add, remove, or list. Must be secified as a positive integer. If not specified, the rule is added as rule 1.
              - [-in/-out] (str): The direction of the rule. Use '-in' for incoming traffic, '-out' for outgoing traffic. If not specified during addition, the rule applies to both directions.
              - <addr> (str): The IPv4 address or range. You must specify an address within the range of 10.0.0.1 to 10.0.0.255

        Commands:
                1. Adding a Rule: 
                     python task2-g20.py add [rule] [-in|-out] <addr>
                2. Removing a Rule:
                     python task2-g20.py remove <rule> [-in|-out]
                3. Listing Rules:
                     python task2-g20.py list [rule] [-in|-out] [addr]
              
        This script was made by group 20 for CW1 of F21CN.
        Made with <3!
        ''')
        return

    command = arguments[0]

    # ADD request 
    if command == "add":
        rule_num = 1
        direction = "both"
        addr = None

        # Parse based on possible argument orders
        for arg in arguments[1:]:
            if arg.isdigit():
                rule_num = int(arg)
            elif arg in ["-in", "-out"]:
                direction = arg[1:]
            elif "." in arg or "-" in arg:
                addr = arg

        # Validate address before calling add_rule
        valid = False
        if addr:
            # Try to validate the address or range
            try:
                allowed_start_ip = ip.ip_address("10.0.0.0")    # Convert allowed start to IP object
                allowed_end_ip = ip.ip_address("10.0.0.255")    # Convert allowed end to IP object
                if '-' in addr:  # Check if the input is a range
                    start, end = addr.split('-')    # Split range into start and end
                    start_ip = ip.ip_address(start) # Convert start to IP object
                    end_ip = ip.ip_address(end) # Convert end to IP object
                    if (allowed_start_ip <= start_ip <= allowed_end_ip and  # Start must be in allowed range
                        allowed_start_ip <= end_ip <= allowed_end_ip and    # End must be in allowed range
                        start_ip <= end_ip):    # Start must be <= end
                        valid = True
                else:
                    ip_addr = ip.ip_address(addr)  # Convert address to IP object
                    if (allowed_start_ip <= ip_addr <= allowed_end_ip):  # Must be in allowed range
                        valid = True
            except ValueError:  # If conversion fails, it's not valid
                valid = False
        if not addr or not valid:
            print("Please provide a valid IPv4 address or address range in 10.0.0.0-10.0.0.255")
            return
        
        # finally call add_rule with parsed parameters
        add_rule(rule_num, direction, addr)

    # REMOVE request
    elif command == "remove":
        rule_num = None
        direction = None

        # for each argument parse based on possible orders
        for arg in arguments[1:]:
            if arg.isdigit():
                rule_num = int(arg)
            elif arg in ["-in", "-out"]:
                direction = arg[1:]

        delete_rule(rule_num, direction)

    # LIST request
    elif command == "list":
        rule_num = None
        direction = None
        addr = None

        # for each argument parse based on possible orders
        for arg in arguments[1:]:
            if arg.isdigit():
                rule_num = int(arg)
            elif arg in ["-in", "-out"]:
                direction = arg[1:]
            elif "." in arg or "-" in arg:
                addr = arg

        list_rules(rule_num, direction, addr)

    else:
        print(f"Unknown command: {command}")

# ----------------------------------------------------------------------------------
# Main

if __name__ == "__main__":
    main()


