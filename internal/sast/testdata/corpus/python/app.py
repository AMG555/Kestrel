import hashlib
import os
import pickle
import subprocess
import yaml


def handler(request):
    command = request.args["cmd"]
    os.system(command)
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    target = request.args.get("target")
    return open(target).read()


def other(request):
    query = "SELECT * FROM accounts WHERE name = '%s'" % request.form["name"]
    result = pickle.loads(request.data)
    digest = hashlib.md5(result).hexdigest()
    unsafe = yaml.load(request.data)
    return query, digest, unsafe


api_key = "s3cr3t-value-987654"
