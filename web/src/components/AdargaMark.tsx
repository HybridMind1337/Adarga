import React from "react";

interface AdargaMarkProps {
  className?: string;
}

export function AdargaMark({ className = "h-6 w-6" }: AdargaMarkProps) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M16 2.5L27.5 7.2V15.4C27.5 22.3 22.6 27.6 16 29.8C9.4 27.6 4.5 22.3 4.5 15.4V7.2L16 2.5Z"
        fill="#0f1011"
        stroke="#5e6ad2"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M16 7.5L22.5 10.3V15.3C22.5 19.6 19.6 23 16 24.5C12.4 23 9.5 19.6 9.5 15.3V10.3L16 7.5Z"
        fill="rgba(94,106,210,0.16)"
        stroke="#828fff"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <path
        d="M16 11.2L19.4 19.8H17.4L16.7 17.9H15.3L14.6 19.8H12.6L16 11.2ZM16 14.3L15.7 16.3H16.3L16 14.3Z"
        fill="#f7f8f8"
      />
    </svg>
  );
}
