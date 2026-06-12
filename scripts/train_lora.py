from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

import torch
import yaml
from datasets import DatasetDict, load_dataset
from peft import LoraConfig
from transformers import AutoTokenizer, set_seed
from trl import SFTConfig, SFTTrainer

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_security_assistant.prompting import load_text


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fine-tune Qwen2.5-7B-Instruct with BF16 LoRA.")
    parser.add_argument("--config", required=True, help="YAML config file.")
    parser.add_argument("--train-file", required=True, help="Training JSONL file.")
    parser.add_argument("--validation-file", required=True, help="Validation JSONL file.")
    parser.add_argument("--output-dir", required=True, help="Training output directory.")
    return parser.parse_args()


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def preprocess_dataset(dataset: DatasetDict, tokenizer, system_prompt: str) -> DatasetDict:
    def convert(example: dict) -> dict:
        chat_prompt = tokenizer.apply_chat_template(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": example["prompt"]},
            ],
            tokenize=False,
            add_generation_prompt=True,
        )
        return {
            "prompt": chat_prompt,
            "completion": example["completion"],
        }

    return dataset.map(convert, remove_columns=dataset["train"].column_names)


def main() -> None:
    args = parse_args()
    config = load_config(args.config)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    seed = int(config["seed"])
    random.seed(seed)
    set_seed(seed)

    dataset = load_dataset(
        "json",
        data_files={
            "train": args.train_file,
            "validation": args.validation_file,
        },
    )

    tokenizer = AutoTokenizer.from_pretrained(config["base_model"], use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    system_prompt = load_text(ROOT / config["system_prompt_path"])
    dataset = preprocess_dataset(dataset, tokenizer, system_prompt)

    lora = config["lora"]
    peft_config = LoraConfig(
        r=lora["r"],
        lora_alpha=lora["alpha"],
        lora_dropout=lora["dropout"],
        bias=lora["bias"],
        task_type=lora["task_type"],
        target_modules=lora["target_modules"],
    )

    training_args = SFTConfig(
        output_dir=str(output_dir),
        learning_rate=float(config["learning_rate"]),
        weight_decay=float(config["weight_decay"]),
        warmup_ratio=float(config["warmup_ratio"]),
        num_train_epochs=int(config["num_train_epochs"]),
        lr_scheduler_type=config["lr_scheduler_type"],
        per_device_train_batch_size=int(config["per_device_train_batch_size"]),
        per_device_eval_batch_size=int(config["per_device_eval_batch_size"]),
        gradient_accumulation_steps=int(config["gradient_accumulation_steps"]),
        gradient_checkpointing=bool(config["gradient_checkpointing"]),
        logging_steps=int(config["logging_steps"]),
        eval_strategy="steps",
        eval_steps=int(config["eval_steps"]),
        save_steps=int(config["save_steps"]),
        save_total_limit=int(config["save_total_limit"]),
        bf16=bool(config["bf16"]),
        packing=bool(config["packing"]),
        dataloader_num_workers=int(config["dataloader_num_workers"]),
        report_to=[] if str(config["report_to"]).lower() == "none" else [config["report_to"]],
        max_length=int(config["max_seq_length"]),
        completion_only_loss=True,
        save_strategy="steps",
        logging_strategy="steps",
        dataset_num_proc=1,
        model_init_kwargs={"torch_dtype": torch.bfloat16},
    )

    trainer = SFTTrainer(
        model=config["base_model"],
        args=training_args,
        train_dataset=dataset["train"],
        eval_dataset=dataset["validation"],
        processing_class=tokenizer,
        peft_config=peft_config,
    )
    trainer.train()

    final_dir = output_dir / "checkpoint-final"
    trainer.model.save_pretrained(final_dir)
    tokenizer.save_pretrained(final_dir)

    metrics = trainer.evaluate()
    (output_dir / "final_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

