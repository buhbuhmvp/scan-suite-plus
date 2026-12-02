def get_tutorial(step):
    tutorials = {
        "step1": {
            "title": "Step 1: Enter the target URL",
            "image": "<svg xmlns='http://www.w3.org/2000/svg' width='600' height='300'><rect x='10' y='20' width='580' height='260' fill='white' stroke='black'/><text x='50' y='80' font-family='monospace' font-size='18'>Target: [insert_url_here]</text><rect x='50' y='120' width='500' height='40' rx='5' fill='lightblue'/><text x='60' y='145' font-family='monospace' font-size='14'>Paste the website you want to scan.</text></svg>",
            "text": "In the top input box, type the full URL of the website you want to scan. Click 'Start Scan' when ready."
        },
        "step2": {
            "title": "Step 2: Select your test tasks",
            "image": "<svg xmlns='http://www.w3.org/2000/svg' width='600' height='300'><rect x='10' y='20' width='580' height='260' fill='white' stroke='black'/><text x='50' y='80' font-family='monospace' font-size='18'>Select Tasks:</text><rect x='50' y='120' width='150' height='30' fill='lightgreen'/><text x='60' y='145' font-family='monospace' font-size='14'>[x] XSS</text><rect x='250' y='120' width='150' height='30' fill='lightgreen'/><text x='260' y='145' font-family='monospace' font-size='14'>[x] SQLi</text><rect x='450' y='120' width='150' height='30' fill='lightgreen'/><text x='460' y='145' font-family='monospace' font-size='14'>[x] CMD Injection</text></svg>",
            "text": "Check the boxes next to the tests you want to run. Each box is explained below."
        },
        "step3": {
            "title": "Step 3: Run the scan",
            "image": "<svg xmlns='http://www.w3.org/2000/svg' width='600' height='300'><rect x='10' y='20' width='580' height='260' fill='white' stroke='black'/><text x='50' y='80' font-family='monospace' font-size='18'>Click 'Run Scan'</text><rect x='280' y='140' width='240' height='60' fill='lightcoral' rx='5'/><text x='300' y='170' font-family='monospace' font-size='18'>RUN SCAN</text></svg>",
            "text": "Click the big red button to start the scan. The results will appear below."
        },
        "step4": {
            "title": "Step 4: Review the results",
            "image": "<svg xmlns='http://www.w3.org/2000/svg' width='600' height='300'><rect x='10' y='20' width='580' height='260' fill='white' stroke='black'/><rect x='50' y='50' width='200' height='50' fill='lightyellow' rx='5'/><text x='60' y='75' font-family='monospace' font-size='14'>XSS Found!</text><rect x='310' y='50' width='200' height='50' fill='lightyellow' rx='5'/><text x='320' y='75' font-family='monospace' font-size='14'>SQLi Found!</text></svg>",
            "text": "The report window will display all vulnerabilities found, their payloads, and how to fix them."
        }
    }
    return tutorials.get(step, {"title": "Tutorial", "image": "", "text": "Unknown step"})