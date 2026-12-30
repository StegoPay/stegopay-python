# stegopay (Python)

```bash
pip install stegopay
```

```python
import stegopay

client = stegopay.Client()  # reads STEGOPAY_API_KEY
payment = client.payments.create(amount_usd="49.99", order_id="order_1234",
                                 success_url="https://shop.example/thanks")
# redirect the customer to payment["checkout_url"]

# optional: appearance={"accent": "#2340c7", "theme": "dark"} changes how this checkout looks

# in your webhook view, with the RAW body:
event = stegopay.verify_webhook(raw_body, request.headers)  # reads STEGOPAY_WEBHOOK_SECRET
if stegopay.is_paid(event):
    mark_order_paid(event["data"]["order_id"])
```

No dependencies. Python 3.9+. MIT.
