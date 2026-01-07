import json

import requests
import os


def main():
    curr_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(curr_dir, "data/users.json")
    with open(config_path) as f:
        data = json.load(f)
        users = data.get("users")

    for user in users:
        response = requests.post(url="http://127.0.0.1:5000/register", json=user,
                                 headers={"Content-Type": "application/json"})
        if response.status_code != 200:
            print(f"something wrong with {user=}")


if __name__ == '__main__':
    main()