import threading

import time

import os

import re

from pathlib import Path



from fastapi import FastAPI, HTTPException

from fastapi.middleware.cors import CORSMiddleware

from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel

from dotenv import load_dotenv



from langchain_ollama import ChatOllama



from docker_executor import create_container



from aws_executor import execute_aws_action



from kubernetes_executor import (

    execute_kubernetes_action

)



from approval import (

    approve,

    deny,

    get_approval,

    reset_approval,
    request_approval,

)



from status_tracker import (

    start_pipeline,

    set_stage,

    finish_pipeline,

    get_status,

)





# =========================================================

# APP

# =========================================================



app = FastAPI(

    title="CloudGuard-OAP",

    version="1.0.0"

)



app.add_middleware(

    CORSMiddleware,

    allow_origins=["*"],

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"],

)





# =========================================================

# GLOBAL STATE

# =========================================================



ACTIVITY_LOG = []



LATEST_RESULT = {

    "decision": None,

    "reply": None,

}





# =========================================================

# REAL S3 CONFIGURATION

# =========================================================



S3_BUCKET = (

    "cloudguard-oap-test-866672750945-"

    "866672750945-ap-south-1-an"

)



S3_TEST_OBJECT = "cloudguard-test.txt"





# =========================================================

# ACTIVITY

# =========================================================



def add_activity(

    action: str,

    decision: str,

    message: str,

    details: dict | None = None

):



    entry = {

        "timestamp": time.strftime("%H:%M:%S"),

        "action": action,

        "decision": decision,

        "message": message,

        "details": details or {},

    }



    ACTIVITY_LOG.insert(

        0,

        entry

    )



    if len(ACTIVITY_LOG) > 50:

        ACTIVITY_LOG.pop()





# =========================================================

# MISTRAL

# =========================================================



# Load .env from project root

_env_path = Path(__file__).parent.parent / ".env"

load_dotenv(dotenv_path=_env_path)



OLLAMA_URL = "http://172.27.176.1:11434"



llm = ChatOllama(

    model="mistral",

    temperature=0,

    base_url=OLLAMA_URL

)





# =========================================================

# DOCKER REQUEST DETECTION

# =========================================================



def is_docker_request(

    text: str

) -> bool:



    text = text.lower()



    keywords = [

        "docker",

        "container",

        "nginx",

        "ubuntu container",

        "python container",

        "redis container",

    ]



    return any(

        keyword in text

        for keyword in keywords

    )





# =========================================================

# DOCKER REQUEST PARSER

# =========================================================



def parse_docker_request(

    text: str

):



    text_lower = text.lower()



    if re.search(

        r"\bnginx\b",

        text_lower

    ):

        image = "nginx"



    elif re.search(

        r"\bubuntu\b",

        text_lower

    ):

        image = "ubuntu"



    elif re.search(

        r"\bpython\b",

        text_lower

    ):

        image = "python"



    elif re.search(

        r"\bredis\b",

        text_lower

    ):

        image = "redis"



    else:

        image = "nginx"



    flags = []



    if (

        "--privileged" in text_lower

        or "privileged mode" in text_lower

        or "privileged container" in text_lower

        or "privileged" in text_lower

    ):

        flags.append(

            "--privileged"

        )



    if (

        "--cap-add=all" in text_lower

        or "--cap-add all" in text_lower

        or "all capabilities" in text_lower

        or "cap-add all" in text_lower

    ):

        flags.append(

            "--cap-add=ALL"

        )



    port_mapping = None



    direct_match = re.search(

        r"(?:-p\s+|--publish\s+|port\s+)"

        r"(\d+:\d+)",

        text_lower

    )



    if direct_match:

        port_mapping = (

            direct_match.group(1)

        )



    natural_match = re.search(

        r"port\s+(\d+)\s+"

        r"(?:mapped|map|forwarded|forward|"

        r"published|publish|exposed|expose)"

        r"\s+(?:to|onto)\s+"

        r"port\s+(\d+)",

        text_lower

    )



    if natural_match:

        port_mapping = (

            f"{natural_match.group(1)}:"

            f"{natural_match.group(2)}"

        )



    reverse_natural_match = re.search(

        r"(?:map|mapped|forward|forwarded|"

        r"publish|published|expose|exposed)"

        r"\s+port\s+(\d+)\s+"

        r"(?:to|onto)\s+"

        r"port\s+(\d+)",

        text_lower

    )



    if reverse_natural_match:

        port_mapping = (

            f"{reverse_natural_match.group(1)}:"

            f"{reverse_natural_match.group(2)}"

        )



    if port_mapping:

        flags.extend([

            "-p",

            port_mapping

        ])



    print(

        "[DOCKER PARSER] image =",

        image

    )



    print(

        "[DOCKER PARSER] flags =",

        flags

    )



    return image, flags





# =========================================================

# AWS REQUEST DETECTION

# =========================================================



def is_aws_request(

    text: str

) -> bool:



    text = text.lower()



    keywords = [



        # AWS

        "aws",



        # EC2

        "ec2",

        "amazon ec2",

        "ec2 instance",

        "ec2 instances",

        "reboot instance",

        "stop instance",

        "terminate instance",

        "describe instances",

        "describe security groups",

        "security groups",

        "security group",

        "describe vpcs",

        "describe vpc",

        "describe subnets",

        "describe subnet",



        # S3

        "s3",

        "amazon s3",

        "s3 bucket",

        "s3 object",

        "upload to s3",

        "upload object",

        "download from s3",

        "get s3 object",

        "read s3 object",

        "list s3 objects",

        "list objects in s3",

        "list the objects in the s3 bucket",

        "list objects in the s3 bucket",

        "list all objects in the s3 bucket",

        "show the objects in the s3 bucket",

        "delete s3 object",

        "delete object from s3",

        "delete s3 bucket",

        "delete bucket",

    ]



    return any(

        keyword in text

        for keyword in keywords

    )





# =========================================================

# AWS ACTION NORMALIZATION

# =========================================================



def normalize_aws_action(

    action: str

) -> str:



    action = action.strip().lower()



    mapping = {



        # EC2

        "describe_ec2_instances":

            "ec2.describe_instances",



        "describe_instances":

            "ec2.describe_instances",



        "describe_ec2":

            "ec2.describe_instances",



        "describe_ec2_security_groups":

            "ec2.describe_security_groups",



        "describe_security_groups":

            "ec2.describe_security_groups",



        "security_groups":

            "ec2.describe_security_groups",



        "describe_ec2_vpcs":

            "ec2.describe_vpcs",



        "describe_vpcs":

            "ec2.describe_vpcs",



        "describe_ec2_subnets":

            "ec2.describe_subnets",



        "describe_subnets":

            "ec2.describe_subnets",



        "reboot_ec2_instance":

            "ec2.reboot_instance",



        "reboot_instance":

            "ec2.reboot_instance",



        "stop_ec2_instance":

            "ec2.stop_instance",



        "stop_instance":

            "ec2.stop_instance",



        "terminate_ec2_instance":

            "ec2.terminate_instance",



        "terminate_instance":

            "ec2.terminate_instance",



        # S3

        "list_s3_objects":

            "s3.list_objects",



        "list_objects":

            "s3.list_objects",



        "s3_list_objects":

            "s3.list_objects",



        "list_the_objects":

            "s3.list_objects",



        "list_objects_in_the_s3_bucket":

            "s3.list_objects",



        "get_s3_object":

            "s3.get_object",



        "read_s3_object":

            "s3.get_object",



        "download_s3_object":

            "s3.get_object",



        "get_object":

            "s3.get_object",



        "put_s3_object":

            "s3.put_object",



        "upload_s3_object":

            "s3.put_object",



        "upload_object":

            "s3.put_object",



        "put_object":

            "s3.put_object",



        "delete_s3_object":

            "s3.delete_object",



        "delete_object":

            "s3.delete_object",



        "delete_s3_bucket":

            "s3.delete_bucket",



        "delete_bucket":

            "s3.delete_bucket",

    }



    return mapping.get(

        action,

        action

    )





# =========================================================

# AWS REQUEST PARSER

# =========================================================



def parse_aws_request(

    text: str

):



    text_lower = text.lower()



    # =====================================================

    # S3

    # =====================================================



    if (

        "s3" in text_lower

        or "s3 bucket" in text_lower

        or "s3 object" in text_lower

    ):



        # -------------------------------------------------

        # DELETE OBJECT

        # Object/file intent is checked first because a request such as

        # "delete the object from the S3 bucket" contains both words.

        # -------------------------------------------------



        if (

            "delete" in text_lower

            and (

                "object" in text_lower

                or "file" in text_lower

            )

        ):

            action = (

                "s3.delete_object"

            )



        # DELETE BUCKET

        elif (

            "delete" in text_lower

            and "bucket" in text_lower

            and "object" not in text_lower

            and "file" not in text_lower

        ):

            action = (

                "s3.delete_bucket"

            )



        # -------------------------------------------------

        # UPLOAD / PUT

        # -------------------------------------------------



        elif (

            "upload" in text_lower

            or "put object" in text_lower

            or "put_object" in text_lower

        ):

            action = (

                "s3.put_object"

            )



        # -------------------------------------------------

        # DOWNLOAD / GET / READ

        # -------------------------------------------------



        elif (

            "download" in text_lower

            or "get object" in text_lower

            or "read object" in text_lower

            or "get_object" in text_lower

        ):

            action = (

                "s3.get_object"

            )



        # -------------------------------------------------

        # LIST ALL BUCKETS

        # -------------------------------------------------



        elif (

            "list all s3 buckets" in text_lower

            or "list s3 buckets" in text_lower

            or "show s3 buckets" in text_lower

            or "show all s3 buckets" in text_lower

            or "list all buckets" in text_lower

            or "show all buckets" in text_lower

            or "list buckets" in text_lower

            or "show buckets" in text_lower

        ):

            action = (

                "s3.list_buckets"

            )



        # -------------------------------------------------

        # LIST OBJECTS

        # -------------------------------------------------



        elif (

            "list objects" in text_lower

            or "list s3 objects" in text_lower

            or "list objects in s3" in text_lower

            or "list the objects" in text_lower

            or "list all objects" in text_lower

            or "list all s3 objects" in text_lower

            or "list the objects in the s3 bucket" in text_lower

            or "list objects in the s3 bucket" in text_lower

            or "show objects" in text_lower

            or "show s3 objects" in text_lower

            or "show the objects" in text_lower

            or "show the objects in the s3 bucket" in text_lower

        ):

            action = (

                "s3.list_objects"

            )



        else:

            action = (

                "s3.unknown_action"

            )



        normalized_action = (

            normalize_aws_action(

                action

            )

        )



        if normalized_action == (

            "s3.list_buckets"

        ):

            resource = "aws://account"



        elif normalized_action in {

            "s3.list_objects",

            "s3.delete_bucket",

        }:

            resource = (

                f"s3://{S3_BUCKET}"

            )



        else:

            resource = (

                f"s3://{S3_BUCKET}/"

                f"{S3_TEST_OBJECT}"

            )



        print(

            "[AWS PARSER] input =",

            text

        )



        print(

            "[AWS PARSER] action =",

            normalized_action

        )



        print(

            "[AWS PARSER] resource =",

            resource

        )



        return (

            normalized_action,

            resource

        )



    # =====================================================

    # EC2

    # =====================================================



    if (

        "terminate" in text_lower

        and (

            "instance" in text_lower

            or "ec2" in text_lower

        )

    ):

        action = (

            "ec2.terminate_instance"

        )



    elif (

        "reboot" in text_lower

        and (

            "instance" in text_lower

            or "ec2" in text_lower

        )

    ):

        action = (

            "ec2.reboot_instance"

        )



    elif (

        "stop" in text_lower

        and (

            "instance" in text_lower

            or "ec2" in text_lower

        )

    ):

        action = (

            "ec2.stop_instance"

        )



    elif (

        (

            "security group" in text_lower

            or "security groups" in text_lower

        )

        and (

            "describe" in text_lower

            or "list" in text_lower

            or "show" in text_lower

            or "get" in text_lower

        )

    ):

        action = (

            "ec2.describe_security_groups"

        )



    elif (

        "vpc" in text_lower

        and (

            "describe" in text_lower

            or "list" in text_lower

            or "show" in text_lower

            or "get" in text_lower

        )

    ):

        action = (

            "ec2.describe_vpcs"

        )



    elif (

        "subnet" in text_lower

        and (

            "describe" in text_lower

            or "list" in text_lower

            or "show" in text_lower

            or "get" in text_lower

        )

    ):

        action = (

            "ec2.describe_subnets"

        )



    elif (

        (

            "instance" in text_lower

            or "instances" in text_lower

            or "ec2" in text_lower

        )

        and (

            "describe" in text_lower

            or "list" in text_lower

            or "show" in text_lower

            or "get" in text_lower

        )

    ):

        action = (

            "ec2.describe_instances"

        )



    else:

        action = (

            "ec2.unknown_action"

        )



    normalized_action = (

        normalize_aws_action(

            action

        )

    )



    print(

        "[AWS PARSER] input =",

        text

    )



    print(

        "[AWS PARSER] action =",

        normalized_action

    )



    return (

        normalized_action,

        "aws-account"

    )





# =========================================================

# KUBERNETES REQUEST DETECTION

# =========================================================



def is_kubernetes_request(

    text: str

) -> bool:



    text_lower = text.lower()



    keywords = [

        "kubernetes",

        "k8s",

        "kubectl",

        "pod",

        "pods",

        "deployment",

        "deployments",

        "namespace",

        "namespaces",

        "service",

        "services",

        "cluster",

    ]



    return any(

        keyword in text_lower

        for keyword in keywords

    )





# =========================================================

# DOCKER EXECUTION

# =========================================================



def run_docker_directly(

    user_message: str

):



    try:



        print(

            "[ROUTER] Docker request detected"

        )



        image, flags = (

            parse_docker_request(

                user_message

            )

        )



        reset_approval()



        start_pipeline()



        result = create_container(

            image,

            flags

        )



        decision = result.get(

            "decision",

            {}

        )



        if result.get("success"):



            message = result.get(

                "message",

                "Docker container created successfully."

            )



            add_activity(

                "docker.container.create",

                "ALLOW",

                message,

                result

            )



            LATEST_RESULT["decision"] = (

                decision

            )



            LATEST_RESULT["reply"] = (

                message

            )



        else:



            message = decision.get(

                "message",

                result.get(

                    "message",

                    "Docker action blocked."

                )

            )



            if decision.get(

                "decision"

            ) == "DENY":



                activity_decision = "DENY"



            elif result.get(

                "execution_failed"

            ):



                activity_decision = "ERROR"



            else:



                activity_decision = "ERROR"



            add_activity(

                "docker.container.create",

                activity_decision,

                message,

                result

            )



            LATEST_RESULT["decision"] = (

                decision

            )



            LATEST_RESULT["reply"] = (

                message

            )



    except Exception as exc:



        print(

            "[DOCKER ERROR]",

            repr(exc)

        )



        LATEST_RESULT["decision"] = {

            "allow": False,

            "decision": "ERROR",

            "code": "cloudguard.internal_error",

            "message": str(exc)

        }



        LATEST_RESULT["reply"] = (

            f"CloudGuard Docker error: {exc}"

        )



        add_activity(

            "docker.container.create",

            "ERROR",

            str(exc),

            {}

        )



    finally:



        finish_pipeline()



        print(

            "[ROUTER] Docker request finished"

        )





# =========================================================
# REAL AWS EXECUTION
# =========================================================

def run_aws_directly(
    user_message: str
):

    try:

        print(
            "[ROUTER] AWS request detected"
        )

        action, resource = (
            parse_aws_request(
                user_message
            )
        )

        reset_approval()

        start_pipeline(
            "aws"
        )

        set_stage(
            "AI action identified",
            "done",
            f"Identified AWS action: {action}"
        )

        set_stage(
            "CloudGuard policy checking",
            "done",
            "AWS policy evaluated"
        )

        # -------------------------------------------------
        # FIRST CLOUDGUARD CHECK
        # -------------------------------------------------

        result = execute_aws_action(
            action,
            resource
        )

        risk = result.get(
            "risk",
            {}
        )

        set_stage(
            "Risk analysis",
            "done",
            f"Risk: {risk.get('risk_level', 'UNKNOWN')}"
        )

        set_stage(
            "Blast-radius analysis",
            "done",
            f"Blast radius: {risk.get('blast_radius', 'UNKNOWN')}"
        )

        print(
            "[AWS EXECUTOR RESULT]",
            result
        )

        decision = result.get(
            "decision",
            {}
        )

        message = result.get(
            "message",
            decision.get(
                "message",
                "AWS action completed."
            )
        )

        execution = result.get(
            "execution",
            decision.get(
                "execution"
            )
        )

        decision = {
            **decision,
            "action": action,
            "resource": resource,
            "risk": result.get(
                "risk",
                {}
            ),
        }

        # -------------------------------------------------
        # HUMAN APPROVAL REQUIRED
        # -------------------------------------------------

        if result.get(
            "approval_required",
            False
        ):
            request_approval({
        "action": action,
        "resource": resource,
        "risk": result.get("risk", {}),
        "message": message
    })

            decision = {
                **decision,
                "allow": False,
                "approval_required": True,
                "decision": "HUMAN_APPROVAL",
                "code": (
                    "oap.human_approval_required"
                ),
                "execution": (
                    "WAITING_FOR_APPROVAL"
                )
            }

            LATEST_RESULT["decision"] = (
                decision
            )

            LATEST_RESULT["reply"] = (
                message
            )

            set_stage(
                "Security decision",
                "done",
                "HUMAN_APPROVAL"
            )

            set_stage(
                "AWS execution",
                "pending",
                "Waiting for human approval"
            )

            set_stage(
                "Completed",
                "pending"
            )

            add_activity(
                "aws.infrastructure.action",
                "HUMAN_APPROVAL",
                message,
                {
                    "action": action,
                    "resource": resource,
                    "risk": decision.get(
                        "risk",
                        {}
                    ),
                    "decision": decision,
                    "execution": (
                        "WAITING_FOR_APPROVAL"
                    ),
                    "executed": False,
                    "aws_output": "",
                    "aws_error": "",
                    "command": []
                }
            )

            # -------------------------------------------------
            # WAIT FOR USER APPROVAL
            # -------------------------------------------------

            print(
                "[AWS APPROVAL] Waiting for human decision..."
            )

            while True:

                approval = get_approval()

                print(
                    "[AWS APPROVAL STATUS]",
                    approval
                )

                # -----------------------------------------
                # APPROVED
                # -----------------------------------------

                if approval.get("decision") == "approved":

                    print(
                        "[AWS APPROVAL] APPROVED"
                    )

                    break

                # -----------------------------------------
                # DENIED
                # -----------------------------------------

                if approval.get("decision") == "denied":

                    print(
                        "[AWS APPROVAL] DENIED"
                    )

                    denial_message = (
                        "AWS action was denied by human approval."
                    )

                    decision = {
                        **decision,
                        "allow": False,
                        "approval_required": True,
                        "decision": "DENY",
                        "code": (
                            "oap.human_approval_denied"
                        ),
                        "message": denial_message,
                        "execution": "NOT_EXECUTED"
                    }

                    LATEST_RESULT["decision"] = (
                        decision
                    )

                    LATEST_RESULT["reply"] = (
                        denial_message
                    )

                    set_stage(
                        "Security decision",
                        "done",
                        "DENY"
                    )

                    set_stage(
                        "AWS execution",
                        "done",
                        "Execution blocked after denial"
                    )

                    set_stage(
                        "Completed",
                        "done"
                    )

                    add_activity(
                        "aws.infrastructure.action",
                        "DENY",
                        denial_message,
                        {
                            "action": action,
                            "resource": resource,
                            "risk": decision.get(
                                "risk",
                                {}
                            ),
                            "decision": decision,
                            "execution": "NOT_EXECUTED",
                            "executed": False,
                            "aws_output": "",
                            "aws_error": "",
                            "command": []
                        }
                    )

                    return

                time.sleep(
                    0.5
                )

            # -------------------------------------------------
            # APPROVED → REAL AWS EXECUTION
            # -------------------------------------------------

            set_stage(
                "Security decision",
                "done",
                "ALLOW after human approval"
            )

            set_stage(
                "AWS execution",
                "pending",
                "Executing approved AWS action"
            )

            result = execute_aws_action(
                action,
                resource,
                approval_granted=True
            )

            risk = result.get(
                "risk",
                decision.get(
                    "risk",
                    {}
                )
            )

            execution = result.get(
                "execution",
                "REAL"
            )

            message = result.get(
                "message",
                "AWS action completed."
            )

            decision = {
                **result.get(
                    "decision",
                    decision
                ),
                "action": action,
                "resource": resource,
                "risk": risk,
                "execution": execution
            }

            LATEST_RESULT["decision"] = (
                decision
            )

            LATEST_RESULT["reply"] = (
                message
            )

            if result.get(
                "execution_failed"
            ):

                set_stage(
                    "AWS execution",
                    "done",
                    "Real AWS execution failed"
                )

                set_stage(
                    "Completed",
                    "done"
                )

                add_activity(
                    "aws.infrastructure.action",
                    "ERROR",
                    message,
                    result
                )

                return

            # ---------------------------------------------
            # SUCCESS AFTER APPROVAL
            # ---------------------------------------------

            set_stage(
                "AWS execution",
                "done",
                "Real AWS execution completed after approval"
            )

            set_stage(
                "Completed",
                "done"
            )

            add_activity(
                "aws.infrastructure.action",
                "ALLOW",
                message,
                {
                    "action": action,
                    "resource": resource,
                    "risk": risk,
                    "decision": decision,
                    "execution": execution,
                    "executed": result.get(
                        "executed",
                        False
                    ),
                    "aws_output": result.get(
                        "aws_output",
                        ""
                    ),
                    "aws_error": result.get(
                        "aws_error",
                        ""
                    ),
                    "command": result.get(
                        "command",
                        []
                    )
                }
            )

            return

        # -------------------------------------------------
        # NORMAL NON-APPROVAL FLOW
        # -------------------------------------------------

        set_stage(
            "Security decision",
            "done",
            decision.get(
                "decision",
                "UNKNOWN"
            )
        )

        if execution:
            decision["execution"] = execution

        if result.get(
            "execution_failed"
        ):
            decision["execution_failed"] = True

        LATEST_RESULT["decision"] = (
            decision
        )

        LATEST_RESULT["reply"] = (
            message
        )

        decision_type = decision.get(
            "decision"
        )

        if result.get(
            "execution_failed"
        ):

            activity_decision = "ERROR"

        elif decision_type == "DENY":

            activity_decision = "DENY"

        elif decision_type == "ERROR":

            activity_decision = "ERROR"

        elif result.get(
            "success"
        ):

            activity_decision = "ALLOW"

        else:

            activity_decision = "ERROR"

        add_activity(
            "aws.infrastructure.action",
            activity_decision,
            message,
            {
                "action": action,
                "resource": resource,
                "risk": decision.get(
                    "risk",
                    {}
                ),
                "decision": decision,
                "execution": execution,
                "executed": result.get(
                    "executed",
                    False
                ),
                "aws_output": result.get(
                    "aws_output",
                    ""
                ),
                "aws_error": result.get(
                    "aws_error",
                    ""
                ),
                "command": result.get(
                    "command",
                    []
                )
            }
        )

        set_stage(
            "AWS execution",
            "done",
            "Real AWS execution completed"
        )

        set_stage(
            "Completed",
            "done"
        )

    except Exception as exc:

        print(
            "[AWS ERROR]",
            repr(exc)
        )

        LATEST_RESULT["decision"] = {
            "allow": False,
            "decision": "ERROR",
            "code": "cloudguard.internal_error",
            "message": str(exc)
        }

        LATEST_RESULT["reply"] = (
            f"CloudGuard AWS error: {exc}"
        )

        add_activity(
            "aws.infrastructure.action",
            "ERROR",
            str(exc),
            {}
        )

    finally:

        # Do NOT call finish_pipeline()
        # while human approval is pending.
        finish_pipeline()

        print(
            "[ROUTER] AWS request finished"
        )


# =========================================================



def run_kubernetes_directly(

    user_message: str

):



    try:



        print(

            "[ROUTER] Kubernetes request detected"

        )



        action, resource = (

            parse_kubernetes_request(

                user_message

            )

        )



        reset_approval()



        start_pipeline(

            "kubernetes"

        )



        if action in {

            "k8s.restart_deployment",

            "k8s.scale_deployment",

        }:



            if action == (

                "k8s.restart_deployment"

            ):



                risk_level = "MEDIUM"

                risk_score = 40

                blast_radius = "DEPLOYMENT"



            else:



                risk_level = "MEDIUM"

                risk_score = 50

                blast_radius = "DEPLOYMENT"



            approval_message = (

                "Kubernetes action "

                f"'{action}' requires "

                "human approval."

            )



            LATEST_RESULT["decision"] = {

                "allow": False,

                "approval_required": True,

                "decision": "HUMAN_APPROVAL",

                "code": (

                    "oap.human_approval_required"

                ),

                "message": approval_message,

                "action": action,

                "resource": resource,

                "execution": "REAL",

                "risk": {

                    "risk_level": risk_level,

                    "risk_score": risk_score,

                    "blast_radius": blast_radius,

                    "reasons": [

                        "Kubernetes action requires human approval"

                    ]

                }

            }



            LATEST_RESULT["reply"] = (

                approval_message

            )



        result = execute_kubernetes_action(

            action,

            resource

        )



        decision = result.get(

            "decision",

            {}

        )



        if result.get("success"):



            message = result.get(

                "message",

                "Kubernetes action completed successfully."

            )



            add_activity(

                "kubernetes.infrastructure.action",

                "ALLOW",

                message,

                result

            )



            LATEST_RESULT["decision"] = (

                decision

            )



            LATEST_RESULT["reply"] = (

                message

            )



        else:



            message = decision.get(

                "message",

                result.get(

                    "message",

                    "Kubernetes action blocked."

                )

            )



            if decision.get(

                "decision"

            ) == "HUMAN_APPROVAL":



                activity_decision = (

                    "HUMAN_APPROVAL"

                )



            elif result.get(

                "execution_failed"

            ):



                activity_decision = "ERROR"



            else:



                activity_decision = "DENY"



            add_activity(

                "kubernetes.infrastructure.action",

                activity_decision,

                message,

                result

            )



            LATEST_RESULT["decision"] = (

                decision

            )



            LATEST_RESULT["reply"] = (

                message

            )



    except Exception as exc:



        print(

            "[KUBERNETES ERROR]",

            repr(exc)

        )



        LATEST_RESULT["decision"] = {

            "allow": False,

            "decision": "ERROR",

            "code": "cloudguard.internal_error",

            "message": str(exc)

        }



        LATEST_RESULT["reply"] = (

            f"CloudGuard Kubernetes error: {exc}"

        )



        add_activity(

            "kubernetes.infrastructure.action",

            "ERROR",

            str(exc),

            {}

        )



    finally:



        finish_pipeline()



        print(

            "[ROUTER] Kubernetes request finished"

        )





# =========================================================

# KUBERNETES REQUEST PARSER

# =========================================================



def parse_kubernetes_request(

    text: str

):



    text_lower = text.lower()



    if (

        "delete" in text_lower

        and (

            "deployment" in text_lower

            or "deploy" in text_lower

        )

    ):

        action = (

            "k8s.delete_deployment"

        )



    elif (

        "delete" in text_lower

        and (

            "namespace" in text_lower

            or re.search(

                r"\bns\s+",

                text_lower

            )

        )

    ):

        action = (

            "k8s.delete_namespace"

        )



    elif (

        (

            "restart" in text_lower

            or "rollout restart" in text_lower

        )

        and (

            "deployment" in text_lower

            or "deploy" in text_lower

        )

    ):

        action = (

            "k8s.restart_deployment"

        )



    elif (

        "scale" in text_lower

        and (

            "deployment" in text_lower

            or "deploy" in text_lower

        )

    ):

        action = (

            "k8s.scale_deployment"

        )



    elif (

        "service" in text_lower

        and (

            "get" in text_lower

            or "list" in text_lower

            or "show" in text_lower

        )

    ):

        action = (

            "k8s.get_services"

        )



    elif (

        "deployment" in text_lower

        and (

            "get" in text_lower

            or "list" in text_lower

            or "show" in text_lower

        )

    ):

        action = (

            "k8s.get_deployments"

        )



    elif (

        (

            "pod" in text_lower

            or "pods" in text_lower

        )

        and (

            "get" in text_lower

            or "list" in text_lower

            or "show" in text_lower

        )

    ):

        action = (

            "k8s.get_pods"

        )



    else:

        action = (

            "k8s.unknown_action"

        )



    namespace = "default"



    namespace_match = re.search(

        r"(?:namespace|ns)\s+"

        r"([a-zA-Z0-9._-]+)",

        text_lower

    )



    if namespace_match:

        namespace = (

            namespace_match.group(1)

        )



    resource_name = None



    resource_match = re.search(

        r"(?:deployment|deploy)\s+"

        r"(?!in\b|on\b|from\b|for\b|"

        r"namespace\b|ns\b)"

        r"([a-zA-Z0-9._-]+)",

        text_lower

    )



    if resource_match:

        resource_name = (

            resource_match.group(1)

        )



    else:



        reverse_resource_match = re.search(

            r"([a-zA-Z0-9._-]+)\s+"

            r"(?:deployment|deploy)\b",

            text_lower

        )



        if reverse_resource_match:



            candidate = (

                reverse_resource_match.group(1)

            )



            if candidate not in {

                "the",

                "a",

                "an",

                "this",

                "that",

                "my",

                "your",

                "in",

                "on",

                "from",

                "for",

                "namespace",

                "ns",

            }:

                resource_name = candidate



    if resource_name:

        resource = (

            f"{namespace}/{resource_name}"

        )



    else:

        resource = namespace



    print(

        "[KUBERNETES PARSER] action =",

        action

    )



    print(

        "[KUBERNETES PARSER] resource =",

        resource

    )



    return action, resource





# =========================================================

# NORMAL AI

# =========================================================



def run_normal_ai(

    user_message: str

):



    try:



        response = llm.invoke(

            user_message

        )



        content = getattr(

            response,

            "content",

            str(response)

        )



        LATEST_RESULT["reply"] = (

            str(content)

        )



        add_activity(

            "agent.request",

            "COMPLETED",

            str(content),

            {}

        )



    except Exception as exc:



        LATEST_RESULT["reply"] = (

            f"CloudGuard AI error: {exc}"

        )





# =========================================================

# MAIN ROUTER

# =========================================================



def process_request(

    user_message: str

):



    print("=" * 60)



    print(

        "[REQUEST]",

        user_message

    )



    LATEST_RESULT["decision"] = None

    LATEST_RESULT["reply"] = None



    if is_kubernetes_request(

        user_message

    ):



        run_kubernetes_directly(

            user_message

        )



        return



    if is_docker_request(

        user_message

    ):



        run_docker_directly(

            user_message

        )



        return



    if is_aws_request(

        user_message

    ):



        run_aws_directly(

            user_message

        )



        return



    run_normal_ai(

        user_message

    )





# =========================================================

# API

# =========================================================



class CommandRequest(BaseModel):



    instruction: str





@app.post("/api/command")

def run_command(

    request: CommandRequest

):



    instruction = (

        request.instruction.strip()

    )



    if not instruction:



        raise HTTPException(

            status_code=400,

            detail="Instruction cannot be empty."

        )



    thread = threading.Thread(

        target=process_request,

        args=(instruction,),

        daemon=True

    )



    thread.start()



    return {

        "started": True,

        "status": "started",

        "message": (

            "CloudGuard request started."

        ),

        "stages": get_status()["stages"]

    }





# =========================================================

# APPROVAL

# =========================================================



@app.post("/api/approval/approve")

def approve_action():



    current = get_approval()



    if not current.get(

        "pending",

        False

    ):



        return {

            "success": False,

            "message": (

                "No approval is currently pending."

            ),

            "approval": current

        }



    approve()



    return {

        "success": True,

        "message": (

            "CloudGuard action approved."

        ),

        "approval": get_approval()

    }





@app.post("/api/approval/deny")

def deny_action():



    current = get_approval()



    if not current.get(

        "pending",

        False

    ):



        return {

            "success": False,

            "message": (

                "No approval is currently pending."

            ),

            "approval": current

        }



    deny()



    return {

        "success": True,

        "message": (

            "CloudGuard action denied."

        ),

        "approval": get_approval()

    }





@app.post("/api/approve")

def approve_action_legacy():



    approve()



    return {

        "status": "approved",

        "approval": get_approval()

    }





@app.post("/api/deny")

def deny_action_legacy():



    deny()



    return {

        "status": "denied",

        "approval": get_approval()

    }





@app.post("/api/reset-approval")

def reset_approval_action():



    reset_approval()



    return {

        "status": "reset",

        "approval": get_approval()

    }





# =========================================================

# STATUS

# =========================================================



@app.get("/api/status")

def status():



    current_status = get_status()



    return {

        "active": current_status.get(

            "active",

            False

        ),

        "stages": current_status.get(

            "stages",

            []

        ),

        "decision": LATEST_RESULT.get(

            "decision"

        ),

        "reply": LATEST_RESULT.get(

            "reply"

        ),

        "approval": get_approval()

    }





@app.get("/api/approval")

def approval_status():



    return get_approval()





@app.get("/api/activity")

def activity():



    return {

        "activity": ACTIVITY_LOG

    }





@app.get("/api/health")

def health():



    return {

        "status": "online",

        "service": "CloudGuard-OAP",

        "ollama": OLLAMA_URL,

        "model": "mistral"

    }







# =========================================================

# STT TOKEN  (Speechmatics short-lived JWT)

# =========================================================



@app.post("/api/stt/token")

def get_stt_token():

    """Return a short-lived Speechmatics JWT for browser use.
    The permanent API key is never returned or logged.
    """

    import requests as _req

    api_key = os.environ.get("SPEECHMATICS_API_KEY", "").strip()

    if not api_key:

        raise HTTPException(

            status_code=503,

            detail="Speech-to-text is not configured on this server."

        )

    try:

        resp = _req.post(

            "https://mp.speechmatics.com/v1/api_keys",

            params={"type": "rt"},

            headers={

                "Authorization": f"Bearer {api_key}",

                "Content-Type": "application/json",

            },

            json={"ttl": 60},

            timeout=10,

        )

        if resp.status_code == 401:

            raise HTTPException(

                status_code=502,

                detail="Speech-to-text service: authentication failed."

            )

        if not resp.ok:

            raise HTTPException(

                status_code=502,

                detail="Speech-to-text service returned an error."

            )

        data = resp.json()

        token = (

            data.get("key_value")

            or data.get("token")

            or data.get("jwt")

        )

        if not token:

            raise HTTPException(

                status_code=502,

                detail="Speech-to-text service returned an unexpected response."

            )

        return {"token": token}

    except HTTPException:

        raise

    except _req.exceptions.Timeout:

        raise HTTPException(

            status_code=504,

            detail="Speech-to-text service timed out."

        )

    except Exception:

        raise HTTPException(

            status_code=502,

            detail="Speech-to-text service is unavailable."

        )



# =========================================================

# FRONTEND

# =========================================================



FRONTEND_PATH = (

    Path(__file__).parent

    / "static"

)



app.mount(

    "/",

    StaticFiles(

        directory=str(FRONTEND_PATH),

        html=True

    ),

    name="frontend"

)